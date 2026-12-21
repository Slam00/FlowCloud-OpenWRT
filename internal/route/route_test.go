package route

import "testing"

func TestRulePresent(t *testing.T) {
	if rulePresent("103:\tfrom all fwmark 0x1000000/0xf000000 lookup 10010\n", 1) {
		t.Fatal("lookup 10010 must not match index 1 (table 1001)")
	}
	if rulePresent("103:\tfrom all fwmark 0x1000000/0xff000000 lookup 1001\n", 1) {
		t.Fatal("wrong mask must not match")
	}
	if !rulePresent("103:\tfrom all fwmark 0x01000000/0x0f000000 lookup 1001\n", 1) {
		t.Fatal("padded fwmark must match index 1")
	}
	if !rulePresent("103:\tfrom all fwmark 0x1000000/0xf000000 lookup 1001\n", 1) {
		t.Fatal("unpadded iproute2 fwmark must match index 1")
	}
}
