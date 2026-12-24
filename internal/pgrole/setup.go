package pgrole

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Nikolay1994Kaz/evidencestore/internal/pgwire"
)

// Setup — роль MCP-сервера в базе: её имя, пароль и таблицы, с которыми
// работают агенты.
type Setup struct {
	Role, Password string
	// Tables — таблицы: схема.таблица.
	Tables []string
	// ReadOnly — агенты только читают.
	ReadOnly bool
}

// SetupSQL — SQL, который заводит эту роль и даёт ей строки названных таблиц и
// ничего больше (esmcp -setup-sql). Его запускает суперпользователь базы. Без
// него администратор заводил роль руками, и сервер отказывал на первом же
// вызове: PostgreSQL даёт каждой роли обрывать чужие сеансы
// (pg_terminate_backend у PUBLIC), а роли сервера этого нельзя (Rights).
//
// Повторный запуск ничего не портит: роль остаётся, пароль ставится тот же.
// Проверка прав — в конце той же транзакции: отказ не оставляет в базе ничего.
// Хранилище улик и откат готовит другой скрипт, escollect -setup-sql: он
// включает всё это.
func SetupSQL(s Setup) (string, error) {
	if s.Role == "" || len(s.Role) > 63 {
		return "", errors.New("the role of the server: a name of 1 to 63 bytes")
	}
	if len(s.Tables) == 0 {
		return "", errors.New("name the tables agents work with: schema.table, separated by commas")
	}
	password, err := pgwire.Verifier(s.Password)
	if err != nil {
		return "", err
	}
	lit, id := pgwire.Literal, pgwire.Ident
	var schemas, tables, classes []string
	for _, t := range s.Tables {
		schema, table, ok := strings.Cut(t, ".")
		if !ok || schema == "" || table == "" || strings.Contains(table, ".") {
			return "", fmt.Errorf("table %q: write it as schema.table, such as public.customers", t)
		}
		if n := id(schema); !slices.Contains(schemas, n) {
			schemas = append(schemas, n)
		}
		n := id(schema) + "." + id(table)
		if slices.Contains(tables, n) {
			return "", fmt.Errorf("table %q is named twice", t)
		}
		tables = append(tables, n)
		classes = append(classes, lit(n)+"::regclass")
	}
	role, rights := id(s.Role), "SELECT, INSERT, UPDATE, DELETE"
	if s.ReadOnly {
		rights = "SELECT"
	}
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	p("-- evidencestore: the role the MCP server enters the database with (esmcp -setup-sql).")
	p("-- Run it as a superuser of this database. It makes the role %s, gives it the rows of", role)
	p("-- the tables named below and nothing else, and checks that nothing else came to it from")
	p("-- elsewhere. All of it is one transaction: a refusal leaves the database as it was.")
	p("-- The password itself is not here, only what PostgreSQL keeps in its place.")
	p("BEGIN;")
	p("SET LOCAL search_path = pg_catalog, pg_temp;")
	p("DO $evidence$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = %s) THEN CREATE ROLE %s; END IF; END $evidence$;", lit(s.Role), role)
	p("ALTER ROLE %s LOGIN PASSWORD %s;", role, lit(password))
	p("-- Defaults of its sessions; the server sets its own at every connection.")
	p("ALTER ROLE %s SET statement_timeout = '60s';", role)
	p("ALTER ROLE %s SET lock_timeout = '10s';", role)
	p("ALTER ROLE %s SET idle_in_transaction_session_timeout = '5min';", role)
	p("DO $evidence$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %%I TO %%I', current_database(), %s); END $evidence$;", lit(s.Role))
	p("GRANT USAGE ON SCHEMA %s TO %s;", strings.Join(schemas, ", "), role)
	p("GRANT %s ON %s TO %s;", rights, strings.Join(tables, ", "), role)
	if !s.ReadOnly {
		p("-- A serial column takes its number with the rights of whoever inserts the row.")
		p("DO $evidence$ DECLARE counter regclass; BEGIN")
		p("  FOR counter IN SELECT DISTINCT q.oid::regclass FROM unnest(ARRAY[%s]) AS t(oid)", strings.Join(classes, ", "))
		p("      JOIN pg_attrdef d ON d.adrelid = t.oid")
		p("      JOIN pg_depend u ON u.classid = 'pg_attrdef'::regclass AND u.objid = d.oid AND u.refclassid = 'pg_class'::regclass")
		p("      JOIN pg_class q ON q.oid = u.refobjid AND q.relkind = 'S' LOOP")
		p("    EXECUTE format('GRANT USAGE ON SEQUENCE %%s TO %%I', counter, %s);", lit(s.Role))
		p("  END LOOP;")
		p("END $evidence$;")
	}
	p("-- PostgreSQL lets every role end and cancel the sessions of its own role. An agent's SQL runs")
	p("-- as this role: it could cut the server off in the middle of an action. The right stays with")
	p("-- superusers and the members of pg_signal_backend.")
	p("DO $evidence$ DECLARE f regprocedure; BEGIN")
	p("  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p")
	p("    WHERE p.proname IN ('pg_terminate_backend', 'pg_cancel_backend') AND p.pronamespace = 'pg_catalog'::regnamespace LOOP")
	p("    EXECUTE format('REVOKE EXECUTE ON FUNCTION %%s FROM PUBLIC', f);")
	p("    EXECUTE format('GRANT EXECUTE ON FUNCTION %%s TO pg_signal_backend', f);")
	p("  END LOOP;")
	p("END $evidence$;")
	p("-- What the role can do beyond that: the server checks the same at every connection.")
	p("DO $evidence$ DECLARE bad text; BEGIN")
	p("  SELECT string_agg(DISTINCT x, ', ') INTO bad FROM (")
	p("    %s", Rights(lit(s.Role)))
	p("  ) AS rights;")
	p("  IF bad IS NOT NULL THEN")
	p("    RAISE EXCEPTION 'evidencestore: %%', bad USING HINT = %s;", lit(Hint))
	p("  END IF;")
	p("END $evidence$;")
	p("COMMIT;")
	return b.String(), nil
}
