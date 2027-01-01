package socketauth

import "testing"

func TestOwnerOnlySDDL(t *testing.T) {
	const sid = "S-1-5-21-3623811015-3361044348-30300820-1013"
	for _, tc := range []struct {
		name string
		dir  bool
		want string
	}{
		{
			name: "file",
			dir:  false,
			want: "D:P(A;;FA;;;" + sid + ")",
		},
		{
			name: "directory",
			dir:  true,
			want: "D:P(A;OICI;FA;;;" + sid + ")",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ownerOnlySDDL(sid, tc.dir); got != tc.want {
				t.Fatalf("ownerOnlySDDL(%q, %v) = %q, want %q", sid, tc.dir, got, tc.want)
			}
		})
	}
}
