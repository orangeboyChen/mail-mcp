package events

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/callbackorigin"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

func TestCallbackOriginsRestrictPendingDelivery(t *testing.T) {
	g := NewWithT(t)
	origins, err := callbackorigin.Parse("https://receiver.example,https://agent.example:54443")
	g.Expect(err).NotTo(HaveOccurred())
	s := Service{CallbackOrigins: origins, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	g.Expect(s.callbackAllowed("https://receiver.example/inbound")).To(BeTrue())
	g.Expect(s.callbackAllowed("https://agent.example:54443/inbound")).To(BeTrue())
	g.Expect(s.callbackAllowed("https://agent.example/inbound")).To(BeFalse())
	g.Expect(s.callbackAllowed("%")).To(BeFalse())
	out := s.post(t.Context(), "delivery", postgres.Subscription{URL: "https://other.example/inbound"}, "synthetic", nil, nil, "")
	g.Expect(out.Status).To(Equal(http.StatusForbidden))
	g.Expect(out.Reason).To(Equal("origin_blocked"))
}
