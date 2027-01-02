package compliance

import (
	"context"
	"testing"
)

type stubPageGetter struct {
	pages []connectionsPage
	idx   int
}

func (s *stubPageGetter) Get(_ context.Context, _ string, out interface{}) error {
	dst := out.(*connectionsPage)
	if s.idx < len(s.pages) {
		*dst = s.pages[s.idx]
		s.idx++
	}
	return nil
}

func TestPageIterator_SkipsEmptyIntermediatePageAndDetectsTokenCycle(t *testing.T) {
	tokA := "tok-a"
	tokB := "tok-b"
	getter := &stubPageGetter{
		pages: []connectionsPage{
			{Connections: []ConnectionEvent{{IP: "203.0.113.1"}}, HasMore: true, NextPageToken: &tokA},
			{Connections: nil, HasMore: true, NextPageToken: &tokB},
			{Connections: []ConnectionEvent{{IP: "203.0.113.2"}}, HasMore: true, NextPageToken: &tokA},
		},
	}
	iter := NewPageIterator(getter, ConnectionQuery{Limit: 10})
	all, err := CollectAll(context.Background(), iter)
	if err != nil {
		t.Fatalf("CollectAll unexpected error: %v", err)
	}
	if len(all) != 2 || all[0].IP != "203.0.113.1" || all[1].IP != "203.0.113.2" {
		t.Fatalf("got %+v, want 2 events across empty intermediate page with cycle termination", all)
	}
}
