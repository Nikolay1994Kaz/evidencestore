// Package ship — транспорт копии наружу: объектное хранилище за интерфейсом
// Remote, каталог (file://) или S3-совместимый бакет (s3://, подпись SigV4
// без aws-sdk). Что, когда и под какими ключами копировать, решает
// вызывающий (internal/store/replica.go).
package ship

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// Remote — минимальный контракт объектного хранилища. Ключи — относительные
// пути в POSIX-стиле ("evidence/seg_….log/<начало>-<конец>"). Реализации:
// файловая директория (file://) и S3-совместимый бакет (s3://). Удаления в
// контракте нет: из копии улик не удаляется ничего.
type Remote interface {
	// Put полностью записывает объект. Существующий ключ перезаписывается:
	// так повтор после сбоя не падает.
	Put(ctx context.Context, key string, data []byte) error
	// Get возвращает содержимое объекта. Отсутствующий ключ → ErrNotExist.
	Get(ctx context.Context, key string) ([]byte, error)
	// List возвращает все ключи с данным префиксом (рекурсивно).
	List(ctx context.Context, prefix string) ([]string, error)
}

// ErrNotExist сигнализирует об отсутствии объекта (аналог os.ErrNotExist).
var ErrNotExist = fmt.Errorf("ship: object does not exist")

// OpenRemote разбирает URL хранилища и возвращает бэкенд.
//
//	file:///abs/path            — директория (NFS/rclone-mount/локальные тесты)
//	s3://bucket/prefix?endpoint=https://minio:9000&region=us-east-1
//	                            — S3-совместимый бакет; креды из env
//	                              (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)
func OpenRemote(rawURL string) (Remote, error) { return openRemote(rawURL, defaultCreds) }

// OpenRemoteEnv — то же, но ключи S3 берутся только из своих переменных
// окружения: <env>_ACCESS_KEY_ID, <env>_SECRET_ACCESS_KEY, <env>_SESSION_TOKEN.
// Свидетель голов (witness.url) — чужое хранилище со своими ключами: ключи
// копии наружу (AWS_*) ему не подставляются.
func OpenRemoteEnv(rawURL, env string) (Remote, error) {
	return openRemote(rawURL, func() (string, string, string, error) {
		id, key := os.Getenv(env+"_ACCESS_KEY_ID"), os.Getenv(env+"_SECRET_ACCESS_KEY")
		if id == "" || key == "" {
			return "", "", "", fmt.Errorf("ship: s3 credentials not set (%s_ACCESS_KEY_ID/%s_SECRET_ACCESS_KEY)", env, env)
		}
		return id, key, os.Getenv(env + "_SESSION_TOKEN"), nil
	})
}

// credsFunc — откуда клиент S3 берёт ключи: access, secret, session token.
type credsFunc func() (access, secret, token string, err error)

func openRemote(rawURL string, creds credsFunc) (Remote, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("ship: bad url %q: %w", rawURL, err)
	}
	switch u.Scheme {
	case "file":
		// file:///abs/path → Host пуст, Path = /abs/path.
		if u.Host != "" || u.Path == "" {
			return nil, fmt.Errorf("ship: file URL must be file:///abs/path, got %q", rawURL)
		}
		return &fileRemote{root: u.Path}, nil
	case "s3":
		return newS3RemoteWith(u, creds)
	default:
		return nil, fmt.Errorf("ship: unsupported scheme %q (want file:// or s3://)", u.Scheme)
	}
}

// joinKey склеивает сегменты ключа, отбрасывая пустые.
func joinKey(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		p = strings.Trim(p, "/")
		if p == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('/')
		}
		b.WriteString(p)
	}
	return b.String()
}

// MaxObject — предел ответа S3 в байтах: объект и страница листинга. Куски
// копии хранилище пишет до 16 МиБ (store.replicaChunk, с шифрованием — на
// десятки байт больше), страница листинга — тысяча ключей. Ответ без предела
// читался в память целиком, сколько бы ни прислал тот, кто отвечает за бакет
// (P-469).
const MaxObject = 64 << 20

// readLimited читает ответ целиком, но не больше limit байт: ответ длиннее —
// ошибка, а не его начало (обрезанный кусок копии — другой кусок).
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("the answer is longer than the limit of %d bytes", limit)
	}
	return b, nil
}
