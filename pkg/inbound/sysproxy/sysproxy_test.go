package sysproxy

import "testing"

func TestSysProxyValidationAndRestore(t *testing.T) {
	if _, err := Enable("bad-addr", nil); err == nil {
		t.Fatal("expected error for invalid address")
	}
	var restored bool
	m := &Manager{restoreFn: func() error { restored = true; return nil }}
	if err := m.Restore(); err != nil || !restored {
		t.Fatalf("restore failed: err=%v restored=%v", err, restored)
	}
	// Idempotent second restore.
	if err := m.Restore(); err != nil {
		t.Fatalf("second restore failed: %v", err)
	}
}
