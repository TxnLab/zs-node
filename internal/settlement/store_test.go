/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import "testing"

func TestMemoryStore(t *testing.T) {
	runStoreContract(t, func(_ *testing.T) Store { return NewMemoryStore() })
}
