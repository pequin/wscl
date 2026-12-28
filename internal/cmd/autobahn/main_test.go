// Copyright 2026 Vasiliy Vdovin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	index := []byte(`{"wscl": {
		"1.1.1": {"behavior": "OK", "behaviorClose": "OK"},
		"9.1.1": {"behavior": "NON-STRICT", "behaviorClose": "OK"},
		"7.1.6": {"behavior": "INFORMATIONAL", "behaviorClose": "INFORMATIONAL"},
		"13.3.1": {"behavior": "UNIMPLEMENTED", "behaviorClose": "UNIMPLEMENTED"},
		"13.4.1": {"behavior": "UNIMPLEMENTED", "behaviorClose": "UNIMPLEMENTED"},
		"5.1": {"behavior": "FAILED", "behaviorClose": "OK"},
		"10.1.1": {"behavior": "OK", "behaviorClose": "WRONG CODE"}
	}}`)
	sum, problems, err := check(index, []string{"13.3.*"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"5.1: behavior FAILED, close OK",
		"10.1.1: behavior OK, close WRONG CODE",
		"13.4.1: behavior UNIMPLEMENTED, close UNIMPLEMENTED",
	}
	if !reflect.DeepEqual(problems, want) {
		t.Errorf("problems = %q", problems)
	}
	if !strings.HasPrefix(sum, "7 cases: OK 5 NON-STRICT 1 INFORMATIONAL 2 UNIMPLEMENTED 4 FAILED 1 WRONG CODE 1") {
		t.Errorf("summary = %q", sum)
	}

	if _, _, err := check([]byte(`{"other": {}}`), nil); err == nil {
		t.Error("missing agent accepted")
	}
	if _, _, err := check([]byte(`{`), nil); err == nil {
		t.Error("broken JSON accepted")
	}
}

func TestAllowedCase(t *testing.T) {
	for id, want := range map[string]bool{
		"13.3.1": true, "13.3": true, "13.30.1": false, "13.4.1": false, "6.1.1": true,
	} {
		if got := allowedCase(id, []string{"13.3.*", " 6.1.1"}); got != want {
			t.Errorf("allowedCase(%q) = %v", id, got)
		}
	}
}
