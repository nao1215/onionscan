package deanon

import (
	"context"
	"testing"

	"github.com/nao1215/onionscan/internal/model"
)

func TestPostmanCollectionNeedsThePostmanHost(t *testing.T) {
	t.Parallel()

	for content, want := range map[string]bool{
		`<a href="https://www.postman.com/collections/1">`:     true,
		`postman.com/collections/1`:                            true,
		`/files/shop.postman_collection.json`:                  true,
		`<a href="https://notpostman.com/collections/1">`:      false,
		`<a href="https://not-postman.com/collections/stamp">`: false,
	} {
		data := &AnalysisData{Pages: []*model.Page{{URL: "http://test.onion/", Snapshot: content}}}
		findings, err := NewAPILeakAnalyzer().Analyze(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, finding := range findings {
			got = got || finding.Title == "Postman Collection Reference Found"
		}
		if got != want {
			t.Errorf("%s reported = %v, want %v", content, got, want)
		}
	}
}
