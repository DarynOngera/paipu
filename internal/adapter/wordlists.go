package adapter

import "os"

// UserWordlists are small username lists used by default for credential
// tools. Large lists (e.g. rockyou.txt) are deliberately excluded and only
// used when passed explicitly via --wordlists.
var UserWordlists = []string{
	"/usr/share/seclists/Usernames/top-usernames-shortlist.txt",
	"/usr/share/seclists/Usernames/cirt-default-usernames.txt",
	"/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt",
}

// PassWordlists are small password lists used by default for credential tools.
var PassWordlists = []string{
	"/usr/share/seclists/Passwords/Common-Credentials/best1050.txt",
	"/usr/share/wordlists/john.lst",
	"/usr/share/wordlists/seclists/Passwords/Common-Credentials/best1050.txt",
}

// FindFirstWordlist returns the first existing file from the candidate paths,
// or "".
func FindFirstWordlist(paths []string) string {
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// FindUserWordlist returns a default username list, or "".
func FindUserWordlist() string { return FindFirstWordlist(UserWordlists) }

// FindPassWordlist returns a default password list, or "".
func FindPassWordlist() string { return FindFirstWordlist(PassWordlists) }
