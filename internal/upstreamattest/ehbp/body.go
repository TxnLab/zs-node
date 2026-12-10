package ehbp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
)

// sealBody frames a request body as it is read (SPEC §4.3): each frame is a
// big-endian length and one HPKE seal of up to plainFrameLen bytes, so memory
// stays bounded by a frame whatever the body's length.
type sealBody struct {
	src    io.ReadCloser
	s      *hpke.Sender
	plain  []byte
	frame  []byte
	out    []byte
	sealed bool
	err    error
}

func newSealBody(src io.ReadCloser, s *hpke.Sender) *sealBody {
	return &sealBody{src: src, s: s, plain: make([]byte, plainFrameLen)}
}

func (b *sealBody) Read(p []byte) (int, error) {
	for len(b.out) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		n, err := fill(b.src, b.plain)
		if n > 0 {
			ct, serr := b.s.Seal(nil, b.plain[:n])
			if serr != nil {
				b.err = wrapf(HPKESetupFailed, serr, "sealing a request frame")
				continue
			}
			b.frame = binary.BigEndian.AppendUint32(b.frame[:0], uint32(len(ct)))
			b.frame = append(b.frame, ct...)
			b.out = b.frame
			b.sealed = true
		}
		switch {
		case err == nil:
		case err == io.EOF:
			// A sealed request with no frame would give the server nothing to
			// open; SPEC §5.1 says abort rather than send it.
			if !b.sealed {
				b.err = failf(InvalidInput, "the request body is empty")
			} else {
				b.err = io.EOF
			}
		default:
			b.err = err
		}
	}
	n := copy(p, b.out)
	b.out = b.out[n:]
	return n, nil
}

func (b *sealBody) Close() error { return b.src.Close() }

// fill reads until buf is full or the source ends. Unlike io.ReadFull it
// passes a source's own io.ErrUnexpectedEOF through as a failure: a body cut
// short must not be sealed as a complete, shorter prompt.
func fill(src io.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := src.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// sealedLen is the framed length of n plaintext bytes, for a request whose
// length is known: a gateway may want Content-Length over chunked.
func sealedLen(n int64) int64 {
	frames := (n + plainFrameLen - 1) / plainFrameLen
	return n + frames*(lengthLen+aeadTagLen)
}

// openBody reads a response framed as SPEC §4.3 says and releases each
// frame's plaintext once it authenticates. Every failure is sticky, and none
// is io.EOF: a reader of a failed body must never take it for a complete one.
//
// A body cut at a frame boundary still ends in io.EOF, and EHBP cannot tell
// it from a complete one (SPEC §7.5). Whoever reads the plaintext has to know
// where its own format ends.
type openBody struct {
	body    io.ReadCloser
	aead    cipher.AEAD
	base    []byte
	seq     uint64
	hdr     [lengthLen]byte
	nonce   [aeadNonceLen]byte
	ct      []byte
	pending []byte
	err     error
}

func newOpenBody(body io.ReadCloser, secret, enc, nonce []byte) (*openBody, error) {
	key, base, err := deriveResponseKeys(secret, enc, nonce)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, wrapf(HPKESetupFailed, err, "response cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, wrapf(HPKESetupFailed, err, "response cipher")
	}
	return &openBody{body: body, aead: aead, base: base}, nil
}

func (b *openBody) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		b.err = b.next()
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *openBody) Close() error { return b.body.Close() }

// next authenticates the next frame into pending, which may be empty: a frame
// sealing no plaintext still authenticates. Zero-length frames are skipped and
// do not advance the sequence (SPEC §4.3).
func (b *openBody) next() error {
	for {
		if _, err := io.ReadFull(b.body, b.hdr[:]); err != nil {
			switch {
			case errors.Is(err, io.ErrUnexpectedEOF):
				return failf(FramingTruncated, "the body ended inside a length prefix")
			case errors.Is(err, io.EOF):
				return io.EOF
			}
			return err
		}
		n := binary.BigEndian.Uint32(b.hdr[:])
		if n == 0 {
			continue
		}
		if n > maxFrameLen {
			return failf(ChunkTooLarge, "a frame of %d bytes", n)
		}
		ct, err := b.readFrame(int(n))
		if err != nil {
			return err
		}
		if b.seq == math.MaxUint64 {
			return failf(SequenceOverflow, "frame sequence exhausted")
		}
		pt, err := b.aead.Open(ct[:0], chunkNonce(&b.nonce, b.base, b.seq), ct, nil)
		if err != nil {
			return wrapf(AEADDecryptFailed, err, "frame %d", b.seq)
		}
		b.seq++
		b.pending = pt
		return nil
	}
}

// frameReadStep bounds how far the buffer grows ahead of the bytes received.
const frameReadStep = 64 << 10

// readFrame reads n bytes of ciphertext, growing the buffer only as they
// arrive: a length prefix is four bytes anyone on the path can write, and
// allocating its 64 MiB up front would let a stalled response pin that much
// per request.
func (b *openBody) readFrame(n int) ([]byte, error) {
	ct := b.ct[:0]
	for len(ct) < n {
		step := min(n-len(ct), frameReadStep)
		ct = slices.Grow(ct, step)
		m, err := io.ReadFull(b.body, ct[len(ct):len(ct)+step])
		ct = ct[:len(ct)+m]
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, failf(FramingTruncated, "the body ended inside a frame")
			}
			return nil, err
		}
	}
	b.ct = ct
	return ct, nil
}
