// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import "testing"

// A minter that returns no lifetime is a programming error, and we would
// rather crash than guess.
func TestExpiresInPanicsOnNoLifetime(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expiresIn(0) did not panic")
		}
	}()
	expiresIn(0)
}
