rule Suspicious_Phishing_Keywords
{
	meta:
	    description = "Detecteaza cuvinte tipice de phishing"
	    author = "Lucian"
	    severity = "medium"

	strings:
	    $s1 = "verify your account" nocase
            $s2 = "password expired" nocase
            $s3 = "urgent action required" nocase
            $s4 = "click here to login" nocase

	condition:
	    2 of ($s*)
}
