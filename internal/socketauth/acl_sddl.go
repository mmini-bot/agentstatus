package socketauth

// ownerOnlySDDL returns the SDDL for a protected DACL that grants sid exactly
// one full-control ACE. Directories include object and container inherit flags
// so children created inside inherit the owner-only grant.
func ownerOnlySDDL(sid string, dir bool) string {
	if dir {
		return "D:P(A;OICI;FA;;;" + sid + ")"
	}
	return "D:P(A;;FA;;;" + sid + ")"
}
