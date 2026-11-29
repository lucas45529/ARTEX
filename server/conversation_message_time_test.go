package server

import (
	"reflect"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestConversationMessageTimestampPrecision(t *testing.T) {
	zone := time.FixedZone("test", 3600)
	at := time.Date(2026, 11, 29, 12, 34, 56, 0, zone)
	rows := []db.Activity{
		{ID: 1, Summary: "first", CreatedAt: at},
		{ID: 2, Kind: "message", Summary: "second", CreatedAt: at.Add(123456 * time.Microsecond)},
		{ID: 3, Summary: "third", CreatedAt: at.Add(123456789 * time.Nanosecond)},
	}
	want := activityDTOs(rows)
	want[0].TS = "2026-11-29T12:34:56+01:00"
	want[1].TS = "2026-11-29T12:34:56.123456+01:00"
	want[2].TS = "2026-11-29T12:34:56.123456789+01:00"
	if got := conversationMessageDTOs(rows); !reflect.DeepEqual(got, want) {
		t.Fatalf("conversation messages = %#v, want %#v", got, want)
	}
	if got := conversationMessageDTOs(nil); got == nil || len(got) != 0 {
		t.Fatalf("expected an empty list, got %#v", got)
	}
}
