package users

import "testing"

// Публичная почта узнаётся в любом написании и в любой стране, а домен компании за неё не
// принимается, на что бы он ни был похож.
func TestPublicMail(t *testing.T) {
	for domain, want := range map[string]bool{
		"gmail.com": true, "GMail.com": true, "mail.ru": true, "yandex.ru": true, "yandex.kz": true, "yandex.com.tr": true, "ya.ru": true,
		"outlook.com": true, "outlook.fr": true, "hotmail.co.uk": true, "yahoo.co.jp": true, "live.com": true, "icloud.com": true, "qq.com": true,
		"office.example": false, "mail.office.example": false, "gmail.office.example": false, "yandex.office.example": false, "gmail.com.office.example": false,
		"outlook.com.office.kz": false, "live.kz": false, "mail.company.ru": false, "notgmail.com": false, "gmail": false, "gmail.": false, "": false,
	} {
		if got := PublicMail(domain); got != want {
			t.Errorf("%q: %v, want %v", domain, got, want)
		}
	}
}
