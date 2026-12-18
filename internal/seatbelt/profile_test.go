package seatbelt

import (
	"strings"
	"testing"
)

func TestAIProfileDeniesVerlockState(t *testing.T) {
	got, err := Generate(KindAI, Paths{
		Home:        "/Users/ada",
		VerlockHome: "/Users/ada/.verlock",
		Socket:      "/Users/ada/.verlock/verlock.sock",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{
		`(deny file-read* (subpath "/Users/ada/.verlock"))`,
		`(deny file-write* (subpath "/Users/ada/.verlock"))`,
		`(deny file-write-create (subpath "/Users/ada/.verlock"))`,
		`(deny file-write-unlink (literal "/Users/ada/.verlock"))`,
		`(deny file-read* (subpath "/System/Volumes/Data/Users/ada/.verlock"))`,
		`(deny file-write-unlink (literal "/System/Volumes/Data/Users/ada/.verlock"))`,
		`(deny file-write* (subpath "/Users/ada/Library/LaunchAgents"))`,
		`(deny file-write-create (subpath "/System/Volumes/Data/Users/ada/Library/LaunchAgents"))`,
		"(deny lsopen)",
		"(deny appleevent-send)",
		"(deny job-creation)",
		"(allow default)",
	} {
		if !strings.Contains(got, needle) {
			t.Fatalf("missing %s\n%s", needle, got)
		}
	}
	if strings.Contains(got, "(deny network") {
		t.Fatal("AI profile must leave the network available")
	}
}

func TestTestProfileDeniesKeysAndSocket(t *testing.T) {
	got, err := Generate(KindTest, Paths{
		Home:        "/Users/ada",
		VerlockHome: "/Users/ada/.verlock",
		Socket:      `/Users/ada/.verlock/sock"et`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{
		`(deny file-read* (subpath "/Users/ada/.verlock/keys"))`,
		`(deny file-write-create (subpath "/Users/ada/.verlock/keys"))`,
		`(deny file-write-unlink (subpath "/System/Volumes/Data/Users/ada/.verlock/keys"))`,
		`(deny file-read* (literal "/Users/ada/.verlock/sock\"et"))`,
		`(deny network-outbound (literal "/Users/ada/.verlock/sock\"et"))`,
		`(deny network-bind (literal "/System/Volumes/Data/Users/ada/.verlock/sock\"et"))`,
	} {
		if !strings.Contains(got, needle) {
			t.Fatalf("missing %s\n%s", needle, got)
		}
	}
	if strings.Contains(got, "sock\"et") && strings.Contains(got, "sock\"et\n") {
		t.Fatal("quote broke out of the SBPL string")
	}
}

func TestRejectsRelativeAndBreakoutPaths(t *testing.T) {
	_, err := Generate(KindAI, Paths{Home: "ada", VerlockHome: "/Users/ada/.verlock", Socket: "/Users/ada/.verlock/s"})
	if err == nil {
		t.Fatal("relative home")
	}
	_, err = Generate(KindTest, Paths{Home: "/Users/ada", VerlockHome: "/Users/ada/.verlock", Socket: "/Users/ada/.verlock/sock\n(allow default)"})
	if err == nil {
		t.Fatal("newline socket")
	}
	_, err = Generate(Kind("other"), Paths{Home: "/Users/ada", VerlockHome: "/tmp/v", Socket: "/tmp/v/s"})
	if err == nil {
		t.Fatal("unknown kind")
	}
}
