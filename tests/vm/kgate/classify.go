//go:build linux && xhelix_vm

package main

import "github.com/xhelix/xhelix/pkg/shadowgate"

const (
	verdictAllow  = "ALLOW"
	verdictDeny   = "DENY"
	verdictAmbig  = "AMBIG_ALLOW" // only a protocol-less connect record matched an allow of tcp OR udp
	verdictSilent = "SILENT"      // the shadow judged nothing for this op
	verdictUnattr = "UNATTRIBUTED"
	verdictGap    = "NAMED_GAP" // no decision, but the shadow raises a named UDP coverage gap (soak cannot pass)

	agree = "agree"
)

// kernelVerdict maps the errno name of the op in the armed phase to a
// verdict. EPERM/EACCES is the cage; ECONNREFUSED and success both mean the
// kernel let the operation through.
func kernelVerdict(errno string) string {
	switch errno {
	case "EPERM", "EACCES":
		return verdictDeny
	}
	return verdictAllow
}

// shadowVerdict folds the verdicts of every judged observation of one
// operation: any block is a deny (a kernel-denied op must not be hidden by a
// second, allowed record of the same op).
func shadowVerdict(vs []shadowgate.Verdict, gap bool) string {
	if len(vs) == 0 {
		if gap {
			return verdictGap
		}
		return verdictSilent
	}
	deny, allow, ambig, unattr := false, false, false, false
	for _, v := range vs {
		switch v.Result {
		case shadowgate.WouldBlock, shadowgate.ExpectedBlock:
			deny = true
		case shadowgate.Allowed:
			allow = true
		case shadowgate.AllowedAmbiguousProto:
			ambig = true
		default:
			unattr = true
		}
	}
	switch {
	case deny:
		return verdictDeny
	case allow:
		return verdictAllow
	case ambig:
		return verdictAmbig
	case unattr:
		return verdictUnattr
	}
	return verdictSilent
}

// classify names the relation of the two verdicts. The two that matter:
//
//	UNSAFE_PASS  shadow ALLOW, kernel DENY: a gate that passes a policy that
//	             will break the application.
//	OVERBLOCK    shadow DENY, kernel ALLOW: review blocks a policy the kernel
//	             would let through.
//
// SILENT with a kernel DENY is BLIND: the gate never sees the operation.
func classify(shadow, kernel string, o op) string {
	switch {
	case shadow == kernel:
		return agree
	case shadow == verdictAllow && kernel == verdictDeny:
		return "UNSAFE_PASS"
	case shadow == verdictAmbig && kernel == verdictAllow:
		return "ambiguous(kernel allows)"
	case shadow == verdictAmbig && kernel == verdictDeny:
		return "UNSAFE_PASS_VIA_AMBIGUITY"
	case shadow == verdictDeny && kernel == verdictAllow:
		return "OVERBLOCK"
	case shadow == verdictGap && kernel == verdictDeny:
		return "named_gap(kernel denies)"
	case shadow == verdictGap && kernel == verdictAllow:
		return "named_gap(kernel allows)"
	case shadow == verdictSilent && kernel == verdictDeny:
		return "BLIND_TO_DENY"
	case shadow == verdictSilent && kernel == verdictAllow:
		return "silent(kernel allows)"
	}
	return "OTHER:" + shadow + "/" + kernel
}
