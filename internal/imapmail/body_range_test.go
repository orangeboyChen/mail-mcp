package imapmail

import (
	"testing"

	. "github.com/onsi/gomega"
)

func TestBodyRangeBounds(t *testing.T) {
	g := NewWithT(t)
	for _, bounds := range [][2]int64{{-1, 1}, {0, -1}, {0, 0}, {0, 258}} {
		data, ok := fetchBodyRange(nil, 1, bounds[0], bounds[1])
		g.Expect(ok).To(BeFalse())
		g.Expect(data).To(BeNil())
	}
	g.Expect(verifiedBodyEnd(nil, 1, nil)).To(BeFalse())
}
