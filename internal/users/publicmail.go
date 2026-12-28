package users

// ПУБЛИЧНАЯ ПОЧТА — НЕ ДОМЕН КОМПАНИИ (DECISIONS, п. 158; P-1164). Служба с domain
// называет шлюзу и тех, кого в списке нет: довольно почты на этом домене (п. 107). У
// домена компании ящики раздаёт сама компания. На gmail.com или mail.ru ящик заводит кто
// угодно, и domain с таким именем впускал бы всех на свете. А ошибиться легко: установщик
// чата брал домен из почты администратора, и у администратора с личной почтой чат
// открывался всем её владельцам.
//
// Список короткий и один на всех: его спрашивают esgate users add, esgate -check и
// установщик чата (esgate users domain). Полным он не бывает, поэтому это помощь от
// ошибки, а не защита от того, кто её добивается.

import (
	"slices"
	"strings"
)

// publicMail — почтовые службы, где ящик заводит кто угодно.
var publicMail = []string{
	"126.com", "163.com", "aol.com", "bk.ru", "fastmail.com", "foxmail.com", "gmx.com", "gmx.de", "gmx.net", "i.ua",
	"icloud.com", "inbox.ru", "internet.ru", "list.ru", "live.com", "live.ru", "mac.com", "mail.com", "mail.kz", "mail.ru",
	"me.com", "msn.com", "narod.ru", "naver.com", "pm.me", "proton.me", "protonmail.com", "qq.com", "rambler.ru", "tut.by",
	"ukr.net", "web.de", "ya.ru", "ymail.com", "zoho.com", "zohomail.com",
}

// publicMailNames — те, у кого домен в каждой стране свой: yandex.kz, hotmail.co.uk.
var publicMailNames = []string{"gmail", "googlemail", "hotmail", "outlook", "yahoo", "yandex"}

// PublicMail — на домене domain почту заводит себе кто угодно.
func PublicMail(domain string) bool {
	d := strings.ToLower(domain)
	if slices.Contains(publicMail, d) {
		return true
	}
	name, rest, _ := strings.Cut(d, ".")
	rest = strings.TrimPrefix(strings.TrimPrefix(rest, "co."), "com.")
	return slices.Contains(publicMailNames, name) && rest != "" && !strings.Contains(rest, ".")
}
