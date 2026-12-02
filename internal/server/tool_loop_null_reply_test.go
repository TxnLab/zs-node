package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/ticket"
	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/tools"
)

// A JSON null decodes without error into a nil map, and the buffered tool
// loop's helpers write into what they decode. A panic there is recovered into
// a plaintext 500 with no receipt: the operator is paid nothing for the rounds
// it ran and the payer waits out the refund deadline. These run the upstream's
// reply through the whole handler, so each guard is pinned where it is wired,
// and assert the reply ships with a receipt that bills the rounds before it.
func sendForReceipt(t *testing.T, srv *Server, path, body string) (int, *ticket.UsageReceipt) {
	t.Helper()
	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(body), txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code == http.StatusInternalServerError && strings.Contains(rr.Body.String(), `"panic"`) {
		t.Fatal("the handler panicked")
	}
	r, err := unwrapReceiptForTest(t, rr, ephemeral, txID, tk.TicketID)
	if err != nil {
		t.Fatalf("status %d with no readable receipt: %v", rr.Code, err)
	}
	return rr.Code, r
}

const (
	nullReplyChatBody      = `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`
	nullReplyResponsesBody = `{"model":"gpt-test","input":"hi","tools":[{"type":"zs_web_search"}]}`
)

var (
	chatSearchRound      = []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":1000,"completion_tokens":1000,"total_tokens":2000}}`)
	responsesSearchRound = []byte(`{"id":"resp_1","object":"response","status":"completed","output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}],"usage":{"input_tokens":1000,"output_tokens":1000,"total_tokens":2000}}`)
)

func searchRegistry() *tools.Registry {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	return reg
}

type nullReplyCase struct {
	name string
	prov *scriptedProvider
	reg  *tools.Registry
	path string
	body string
	paid bool // an earlier round reported usage, so the receipt bills it
}

func TestToolLoop_NullReplyShipsWithAReceipt(t *testing.T) {
	cases := []nullReplyCase{
		{"chat body null on the first round", &scriptedProvider{chatResps: [][]byte{[]byte(`null`)}}, searchRegistry(),
			"/v1/chat/completions", nullReplyChatBody, false},
		{"chat body null after a paid round", &scriptedProvider{chatResps: [][]byte{chatSearchRound, []byte(`null`)}}, searchRegistry(),
			"/v1/chat/completions", nullReplyChatBody, true},
		{"responses body null on the first round", &scriptedProvider{respondResps: [][]byte{[]byte(`null`)}}, searchRegistry(),
			"/v1/responses", nullReplyResponsesBody, false},
		{"responses body null after a paid round", &scriptedProvider{respondResps: [][]byte{responsesSearchRound, []byte(`null`)}}, searchRegistry(),
			"/v1/responses", nullReplyResponsesBody, true},
	}

	// "message": null reaches SpliceEffectsChatBody only once a round has
	// produced citations to splice.
	cited := tools.NewRegistry()
	cited.Register(&stubToolWithEffects{
		stubTool:  stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		citations: []prototools.CitationEffect{{URL: "https://a.example", Title: "Alpha"}},
	})
	cases = append(cases, nullReplyCase{"chat message null after a cited round",
		&scriptedProvider{chatResps: [][]byte{chatSearchRound, []byte(`{"choices":[{"index":0,"message":null,"finish_reason":"stop"}]}`)}},
		cited, "/v1/chat/completions", nullReplyChatBody, true})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, r := sendForReceipt(t, newToolLoopServer(t, c.prov, c.reg), c.path, c.body)
			if status != http.StatusOK {
				t.Errorf("status = %d, want 200", status)
			}
			if c.paid && r.AmountCharged == 0 {
				t.Error("the receipt bills nothing for the round before the null reply")
			}
		})
	}
}
