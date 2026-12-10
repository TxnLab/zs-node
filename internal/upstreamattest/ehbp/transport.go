package ehbp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
)

// Transport seals every request body to Key and opens every response.
//
// It refuses a request with no body rather than send it in the clear, as SPEC
// §7.4 would: EHBP cannot authenticate the answer to one, and the requests a
// node sends an enclave all carry a prompt.
//
// Only an opened body is authenticated. The status and every header are not
// (SPEC §7.5): the path can relabel a sealed error as a 200, so whether an
// exchange succeeded has to be read from the plaintext.
type Transport struct {
	Key  *PublicKey
	Base http.RoundTripper // http.DefaultTransport when nil

	// PassThroughErrors returns a 4xx or 5xx that carries no nonce as it
	// came, for a caller that must read a gateway's own refusals (a reroute,
	// a rate limit). Its body is unauthenticated and anyone on the path can
	// write it. Without it such a response is an *UnauthenticatedError.
	PassThroughErrors bool
}

// UnauthenticatedError is a 4xx or 5xx that carried no nonce, so nothing in it
// came from the enclave. It keeps the status and none of the body.
type UnauthenticatedError struct{ Status int }

func (e *UnauthenticatedError) Error() string {
	return "ehbp: an unauthenticated " + strconv.Itoa(e.Status) + " in place of a sealed response"
}

// Authenticated reports whether resp's body is one this package opened, rather
// than a 4xx or 5xx passed through under PassThroughErrors. It reads the body
// itself, not a header anyone can set, so a body wrapped since (an
// http.Client with a Timeout does) reads as unauthenticated.
func Authenticated(resp *http.Response) bool {
	_, ok := resp.Body.(*openBody)
	return ok
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	fail := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if t.Key == nil {
		return fail(failf(InvalidInput, "no server key"))
	}
	for name := range req.Header {
		if http.CanonicalHeaderKey(name) == HeaderEncapsulatedKey || http.CanonicalHeaderKey(name) == HeaderResponseNonce {
			return fail(failf(InvalidInput, "the caller set %s", name))
		}
	}
	// A client request's ContentLength of 0 with a body means unknown; an empty
	// body of unknown length is caught on its first read instead.
	if req.Body == nil || req.Body == http.NoBody {
		return fail(failf(InvalidInput, "a request with no body: EHBP cannot authenticate its response"))
	}
	enc, s, secret, err := t.Key.newSender()
	if err != nil {
		return fail(err)
	}

	out := req.Clone(req.Context())
	out.Body = newSealBody(req.Body, s)
	// A replay would need a fresh HPKE context, which only this call has.
	out.GetBody = nil
	out.Header.Set(HeaderEncapsulatedKey, hex.EncodeToString(enc))
	// Left unset, Go asks for gzip and inflates it, and a few bytes of gzip
	// on the path inflate to a flood of empty frames.
	out.Header.Set("Accept-Encoding", "identity")
	out.Header.Del("Content-Length")
	out.ContentLength = -1
	if req.ContentLength > 0 {
		out.ContentLength = sealedLen(req.ContentLength)
	}

	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	return openResponse(resp, secret, enc, t.PassThroughErrors)
}

// openResponse applies SPEC §5.1 and §5.3 to a response to a sealed request.
// On success the body is replaced by its plaintext and the first frame has
// already authenticated, so nothing about the response reaches the caller on
// the strength of a header alone.
func openResponse(resp *http.Response, secret, enc []byte, passThrough bool) (*http.Response, error) {
	fail := func(err error) (*http.Response, error) {
		_ = resp.Body.Close()
		return nil, err
	}
	// A followed redirect would turn the sealed exchange into a bodyless one
	// and return its unauthenticated answer as this one's.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fail(failf(UnexpectedRedirect, "status %d", resp.StatusCode))
	}
	nonces := resp.Header.Values(HeaderResponseNonce)
	switch {
	case len(nonces) > 1:
		return fail(failf(DuplicateResponseNonce, "%d nonce headers", len(nonces)))
	case len(nonces) == 0 && resp.StatusCode >= 400 && resp.StatusCode < 600:
		if keyConfigProblem(resp) {
			return fail(failf(KeyConfigMismatch, "the server refused the key"))
		}
		if !passThrough {
			return fail(&UnauthenticatedError{Status: resp.StatusCode})
		}
		return resp, nil
	case len(nonces) == 0:
		// The substitution SPEC §5.3 exists to stop: a path that strips the
		// header can answer with any plaintext it likes.
		return fail(failf(MissingResponseNonce, "status %d", resp.StatusCode))
	}
	nonce, err := hex.DecodeString(nonces[0])
	if err != nil || len(nonce) != nonceLen {
		return fail(failf(InvalidResponseNonce, "a nonce of %d characters", len(nonces[0])))
	}
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusResetContent {
		return fail(failf(FramingTruncated, "status %d cannot carry a frame", resp.StatusCode))
	}
	body, err := newOpenBody(resp.Body, secret, enc, nonce)
	if err != nil {
		return fail(err)
	}
	// Any 32 bytes pass as a nonce, so only an authenticated frame shows the
	// server answered this request.
	if err := body.next(); err != nil {
		if errors.Is(err, io.EOF) {
			err = failf(FramingTruncated, "no frame authenticated")
		}
		return fail(err)
	}
	resp.Body = body
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	return resp, nil
}

// maxProblemLen bounds the read of a 422 body; a key-config problem is a few
// dozen bytes.
const maxProblemLen = 64 << 10

// keyConfigProblem reads a 422 for SPEC §5.4.2's key-config problem, the
// recoverable refusal. A 422 that is not one passes through, its body intact.
func keyConfigProblem(resp *http.Response) bool {
	if resp.StatusCode != http.StatusUnprocessableEntity {
		return false
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/problem+json" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProblemLen))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
	if err != nil {
		return false
	}
	var p struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(raw, &p) == nil && p.Type == "urn:ietf:params:ehbp:error:key-config"
}
