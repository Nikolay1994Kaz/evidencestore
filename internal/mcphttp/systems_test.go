package mcphttp

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Готовые описания (configs/systems) проверены на подставных серверах, которые
// отвечают формой из документации каждой системы (docs/http.md называет, какой и
// когда). Настоящих систем тут нет: их проверяют чтением и одной правкой на
// своей записи.

// site — подставная система: одна запись и её ответы.
type site struct {
	file    string
	secrets map[string]string
	values  map[string]string
	header  [2]string // заголовок, в котором система ждёт ключ
	rec     string    // запись, как её отдаёт система
	serve   func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) (known bool)
	calls   []siteCall
}

// siteCall — вызов инструмента: что в ответе агенту; у изменения — ещё что ушло
// в систему (path — без адреса, с параметрами) и что стало в записи.
type siteCall struct {
	tool, args string
	want       string
	sent       string
	left       string
}

// gzipped — ответ, сжатый для клиента, который сжатие попросил.
type gzipped struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (w gzipped) Write(b []byte) (int, error) { return w.gz.Write(b) }

func obj(v any, keys ...string) map[string]any {
	for _, k := range keys {
		switch x := v.(type) {
		case map[string]any:
			v = x[k]
		case []any:
			v = x[0]
		}
	}
	m, _ := v.(map[string]any)
	return m
}

func set(rec map[string]any, body map[string]any) {
	for k, v := range body {
		rec[k] = v
	}
}

const moyState = "https://api.moysklad.ru/api/remap/1.2/entity/customerorder/metadata/states/"

var sites = []site{
	{file: "amocrm.json", secrets: map[string]string{"token": "eyJ0eXAi.long.token"}, header: [2]string{"Authorization", "Bearer eyJ0eXAi.long.token"},
		rec: `{"id":19619,"name":"Окна","price":100000,"status_id":142,"pipeline_id":4051,"responsible_user_id":123321,"loss_reason_id":null,"_links":{"self":{"href":"x"}}}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			switch r.Method + " " + r.URL.Path {
			case "GET /api/v4/leads/19619":
				reply(w, 200, rec)
			case "GET /api/v4/leads/19620": // нет такой сделки
				w.WriteHeader(204)
			case "GET /api/v4/leads":
				reply(w, 200, map[string]any{"_page": 1, "_embedded": map[string]any{"leads": []any{rec}}})
			case "GET /api/v4/leads/pipelines":
				reply(w, 200, map[string]any{"_embedded": map[string]any{"pipelines": []any{map[string]any{"id": 4051, "name": "Продажи", "_embedded": map[string]any{"statuses": []any{map[string]any{"id": 143, "name": "Закрыто"}}}}}}})
			case "PATCH /api/v4/leads/19619":
				if fmt.Sprint(body["status_id"]) == "7" {
					reply(w, 400, map[string]any{"title": "Bad Request", "status": 400, "detail": "Request validation failed", "validation-errors": []any{map[string]any{"errors": []any{map[string]any{"path": "status_id", "detail": "The value you selected is not a valid choice."}}}}})
					return true
				}
				set(rec, body)
				reply(w, 200, map[string]any{"id": 19619, "updated_at": 1589556420})
			default:
				return false
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_lead", args: `{"id":19619}`, want: `"price":100000`},
			{tool: "get_lead", args: `{"id":19620}`, want: "has no such record"},
			{tool: "find_leads", args: `{"words":"окна & двери"}`, want: `"name":"Окна"`, sent: "GET /api/v4/leads?limit=50&query=%D0%BE%D0%BA%D0%BD%D0%B0+%26+%D0%B4%D0%B2%D0%B5%D1%80%D0%B8"},
			{tool: "list_pipelines", args: `{}`, want: `"statuses":[{"id":143,"name":"Закрыто"}]`},
			{tool: "update_lead", args: `{"id":19619,"fields":{"price":250000,"status_id":143}}`, want: "committed", sent: `PATCH /api/v4/leads/19619 {"price":250000,"status_id":143}`, left: `"price":250000`},
			{tool: "update_lead", args: `{"id":19619,"fields":{"status_id":7}}`, want: "The value you selected is not a valid choice", left: `"status_id":143`},
		}},
	{file: "bitrix24.json", secrets: map[string]string{"webhook": "xxxxxxxxxxxxxxxx"},
		rec: `{"ID":"410","TITLE":"Ромашка","STAGE_ID":"NEW","CATEGORY_ID":"0","OPPORTUNITY":"1000.00","CURRENCY_ID":"KZT","ASSIGNED_BY_ID":"1","CLOSEDATE":"2026-12-31T03:00:00+03:00","CLOSED":"N"}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			method, ok := strings.CutPrefix(r.URL.Path, "/rest/1/xxxxxxxxxxxxxxxx/")
			if !ok || r.Method != "POST" {
				return false
			}
			switch method {
			case "crm.deal.get":
				reply(w, 200, map[string]any{"result": rec, "time": map[string]any{}})
			case "crm.deal.list":
				reply(w, 200, map[string]any{"result": []any{rec}, "total": 1})
			case "crm.status.list":
				reply(w, 200, map[string]any{"result": []any{map[string]any{"ID": "1", "ENTITY_ID": obj(body, "filter")["ENTITY_ID"], "STATUS_ID": "NEW", "NAME": "Новая"}}})
			case "crm.deal.update":
				for k, v := range obj(body, "fields") {
					switch k {
					case "OPPORTUNITY":
						f, _ := v.(json.Number).Float64()
						v = fmt.Sprintf("%.2f", f)
					case "CLOSEDATE":
						v = fmt.Sprint(v) + "T03:00:00+03:00"
					case "ASSIGNED_BY_ID":
						v = fmt.Sprint(v)
					}
					rec[k] = v
				}
				reply(w, 200, map[string]any{"result": true})
			default:
				return false
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_deal", args: `{"id":410}`, want: `"OPPORTUNITY":"1000.00"`},
			{tool: "find_deals", args: `{"title":"Ром","responsible":1}`, want: `"TITLE":"Ромашка"`,
				sent: `POST /rest/1/xxxxxxxxxxxxxxxx/crm.deal.list {"filter":{"%TITLE":"Ром","=ASSIGNED_BY_ID":1},"order":{"ID":"DESC"},"select":["ID","TITLE","STAGE_ID","OPPORTUNITY","CURRENCY_ID","ASSIGNED_BY_ID"]}`},
			{tool: "list_stages", args: `{"entity":"DEAL_STAGE_2"}`, want: `"STATUS_ID":"NEW"`},
			{tool: "list_stages", args: `{"entity":"SOURCE"}`, want: "does not have the form this server takes"},
			{tool: "update_deal", args: `{"id":410,"fields":{"STAGE_ID":"WON","OPPORTUNITY":2500.5,"CLOSEDATE":"2027-01-15","ASSIGNED_BY_ID":7}}`, want: "committed",
				sent: `POST /rest/1/xxxxxxxxxxxxxxxx/crm.deal.update {"fields":{"ASSIGNED_BY_ID":7,"CLOSEDATE":"2027-01-15","OPPORTUNITY":2500.5,"STAGE_ID":"WON"},"id":410}`, left: `"OPPORTUNITY":"2500.50"`},
		}},
	{file: "moysklad.json", secrets: map[string]string{"token": "0123456789abcdef"}, header: [2]string{"Authorization", "Bearer 0123456789abcdef"},
		rec: `{"id":"7944ef04-f831-11e5-7a69-971500188b19","name":"000039","moment":"2026-12-19 13:50:24.000","sum":150000.0,"applicable":true,"state":{"meta":{"href":"` + moyState + `fb56c504-2e58-11e6-8a84-bae500000069","type":"state"}}}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			if r.Header.Get("Accept-Encoding") != "gzip" { // без него — 415 без тела
				w.WriteHeader(415)
				return true
			}
			gz := gzip.NewWriter(w)
			defer gz.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w = gzipped{w, gz}
			if r.Header.Get("Accept") != "application/json;charset=utf-8" { // другого значения не берёт
				reply(w, 400, map[string]any{"errors": []any{map[string]any{"error": "Неверное значение заголовка 'Accept'", "code": 1062}}})
				return true
			}
			switch r.Method + " " + r.URL.Path {
			case "GET /entity/customerorder/7944ef04-f831-11e5-7a69-971500188b19":
				reply(w, 200, rec)
			case "GET /entity/customerorder":
				reply(w, 200, map[string]any{"meta": map[string]any{"size": 1}, "rows": []any{rec}})
			case "GET /entity/customerorder/metadata":
				reply(w, 200, map[string]any{"states": []any{map[string]any{"id": "fb56cae3-2e58-11e6-8a84-bae50000006a", "name": "Подтвержден", "meta": map[string]any{"href": moyState + "fb56cae3-2e58-11e6-8a84-bae50000006a"}}}})
			case "PUT /entity/customerorder/7944ef04-f831-11e5-7a69-971500188b19":
				if len(fmt.Sprint(body["description"])) > 4096 {
					reply(w, 400, map[string]any{"errors": []any{map[string]any{"error": "Ошибка сохранения объекта: поле 'description' слишком длинное", "code": 3000}}})
					return true
				}
				set(rec, body)
				reply(w, 200, rec)
			default:
				return false
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_order", args: `{"id":"7944ef04-f831-11e5-7a69-971500188b19"}`, want: `"state":"` + moyState + `fb56c504`},
			{tool: "get_order", args: `{"id":"../product"}`, want: "does not have the form"},
			{tool: "find_orders", args: `{"words":"петров"}`, want: `"name":"000039"`, sent: "GET /entity/customerorder?limit=50&order=moment%2Cdesc&search=%D0%BF%D0%B5%D1%82%D1%80%D0%BE%D0%B2"},
			{tool: "list_order_states", args: `{}`, want: `"name":"Подтвержден"`},
			{tool: "update_order", args: `{"id":"7944ef04-f831-11e5-7a69-971500188b19","fields":{"state":"` + moyState + `fb56cae3-2e58-11e6-8a84-bae50000006a"}}`, want: "committed",
				sent: `PUT /entity/customerorder/7944ef04-f831-11e5-7a69-971500188b19 {"state":{"meta":{"href":"` + moyState + `fb56cae3-2e58-11e6-8a84-bae50000006a","mediaType":"application/json","type":"state"}}}`, left: "fb56cae3"},
			{tool: "update_order", args: `{"id":"7944ef04-f831-11e5-7a69-971500188b19","fields":{"description":"Позвонить до 18:00"}}`, want: `"before":{"description":null}`, left: `"description":"Позвонить до 18:00"`},
			{tool: "update_order", args: `{"id":"7944ef04-f831-11e5-7a69-971500188b19","fields":{"description":"` + strings.Repeat("x", 5000) + `"}}`, want: "слишком длинное", left: "Позвонить"},
			{tool: "update_order", args: `{"id":"7944ef04-f831-11e5-7a69-971500188b19","fields":{"state":"https://evil.example/states/1"}}`, want: "does not have the form", left: "fb56cae3"},
		}},
	{file: "kaspi.json", secrets: map[string]string{"token": "kaspi-token-1"}, header: [2]string{"X-Auth-Token", "kaspi-token-1"},
		rec: `{"type":"orders","id":"MTIzNA==","attributes":{"code":"98765","status":"APPROVED_BY_BANK","state":"NEW","totalPrice":15000}}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			// Состав заказа и артикул магазина — как в руководстве партнёра (q3203, q3208).
			switch r.Method + " " + r.URL.EscapedPath() {
			case "GET /orders/MTIzNA==/entries":
				reply(w, 200, map[string]any{"data": []any{map[string]any{"type": "orderentries", "id": "ZTE=", "attributes": map[string]any{"entryNumber": 0, "quantity": 2, "basePrice": 7500, "totalPrice": 15000, "category": map[string]any{"code": "Master - Lamps", "title": "Лампы"}},
					"relationships": map[string]any{"product": map[string]any{"data": map[string]any{"type": "masterproducts", "id": "cDE="}}}}}, "included": []any{}})
				return true
			case "GET /masterproducts/cDE=/merchantProduct":
				reply(w, 200, map[string]any{"data": map[string]any{"type": "merchantproducts", "id": "bTE=", "attributes": map[string]any{"code": "TM-008", "name": "Лампа 8", "manufacturer": "Свет"}}})
				return true
			}
			if r.Header.Get("Content-Type") != "application/vnd.api+json" || r.URL.Path != "/orders" {
				return false
			}
			switch {
			case r.Method == "GET" && r.URL.Query().Get("filter[orders][code]") == "98765", r.URL.Query().Get("filter[orders][state]") == "NEW" && r.URL.Query().Get("filter[orders][creationDate][$ge]") != "":
				reply(w, 200, map[string]any{"data": []any{rec}, "meta": map[string]any{"totalCount": 1}})
			case r.Method == "GET":
				reply(w, 200, map[string]any{"data": []any{}})
			case r.Method == "POST":
				at := obj(body, "data", "attributes")
				if obj(body, "data")["id"] != rec["id"] { // заказ называет id, а не код
					reply(w, 404, map[string]any{"errors": []any{map[string]any{"title": "Order not found"}}})
					return true
				}
				if at["status"] == "CANCELLED" {
					if at["cancellationReason"] == nil {
						reply(w, 400, map[string]any{"errors": []any{map[string]any{"title": "cancellationReason is required"}}})
						return true
					}
					at["status"] = "CANCELLING"
				}
				set(obj(rec, "attributes"), map[string]any{"status": at["status"]})
				reply(w, 200, map[string]any{"data": rec, "included": []any{}})
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_order", args: `{"code":"98765"}`, want: `"id":"MTIzNA=="`, sent: "GET /orders?filter%5Borders%5D%5Bcode%5D=98765"},
			{tool: "get_order", args: `{"code":"1"}`, want: "has no such record"},
			{tool: "list_order_items", args: `{"id":"MTIzNA=="}`, want: `{"basePrice":7500,"category":"Лампы","entry":0,"product":"cDE=","quantity":2,"totalPrice":15000}`, sent: "GET /orders/MTIzNA==/entries"},
			{tool: "list_order_items", args: `{"id":"../98765"}`, want: "id: "},
			{tool: "get_product", args: `{"product":"cDE="}`, want: `{"code":"TM-008","manufacturer":"Свет","name":"Лампа 8"}`, sent: "GET /masterproducts/cDE=/merchantProduct"},
			{tool: "list_orders", args: `{"state":"NEW","since":1766300000000,"page":0}`, want: `"code":"98765"`,
				sent: "GET /orders?filter%5Borders%5D%5BcreationDate%5D%5B%24ge%5D=1766300000000&filter%5Borders%5D%5Bstate%5D=NEW&page%5Bnumber%5D=0&page%5Bsize%5D=100"},
			// id заказа сервер берёт из записи: агент, взявший его от соседнего
			// заказа, отменил бы не тот, который видел человек.
			{tool: "accept_order", args: `{"id":"MTIzNA==","code":"98765","fields":{"status":"ACCEPTED_BY_MERCHANT"}}`, want: "id: accept_order has no such argument", left: "APPROVED_BY_BANK"},
			{tool: "accept_order", args: `{"code":"98765","fields":{"status":"ACCEPTED_BY_MERCHANT"}}`, want: "committed",
				sent: `POST /orders {"data":{"attributes":{"code":"98765","status":"ACCEPTED_BY_MERCHANT"},"id":"MTIzNA==","type":"orders"}}`, left: `"status":"ACCEPTED_BY_MERCHANT"`},
			{tool: "accept_order", args: `{"code":"98765","fields":{"status":"COMPLETED"}}`, want: "is not one of", left: "ACCEPTED_BY_MERCHANT"},
			{tool: "cancel_order", args: `{"code":"98765","why":"MERCHANT_OUT_OF_STOCK","fields":{"status":"CANCELLED"}}`, want: `"now":{"status":"CANCELLING"}`, left: `"status":"CANCELLING"`},
		}},
	{file: "ozon.json", secrets: map[string]string{"key": "0296d4f2-70a1-4c09-b507-904fd05567b9"}, values: map[string]string{"client": "836"}, header: [2]string{"Api-Key", "0296d4f2-70a1-4c09-b507-904fd05567b9"},
		rec: `{"product_id":1179304145,"offer_id":"143210610","price":{"price":"1450.0000","old_price":"1600.0000","min_price":"0.0000","currency_code":"KZT"}}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			if r.Header.Get("Client-Id") != "836" || r.Method != "POST" {
				return false
			}
			switch r.URL.Path {
			case "/v5/product/info/prices":
				reply(w, 200, map[string]any{"cursor": "", "items": []any{rec}, "total": 1})
			case "/v1/product/import/prices":
				p := body["prices"].([]any)[0].(map[string]any)
				res := map[string]any{"product_id": p["product_id"], "offer_id": "143210610", "updated": true, "errors": []any{}}
				price, isText := p["price"].(string)
				if !isText && p["price"] != nil {
					reply(w, 400, map[string]any{"code": 3, "message": "invalid value for string type: price"})
					return true
				}
				// Без валюты цена становится рублёвой, какой бы ни была валюта
				// договора.
				obj(rec, "price")["currency_code"] = "RUB"
				if c, ok := p["currency_code"]; ok {
					obj(rec, "price")["currency_code"] = c
				}
				if price == "1" {
					res["updated"], res["errors"] = false, []any{map[string]any{"code": "price_too_low", "message": "price is too low"}}
				} else {
					for _, k := range []string{"price", "old_price", "min_price"} {
						if v, ok := p[k].(string); ok {
							obj(rec, "price")[k] = v + ".0000"
						}
					}
				}
				reply(w, 200, map[string]any{"result": []any{res}})
			default:
				return false
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_price", args: `{"product_id":1179304145}`, want: `"price":"1450.0000"`, sent: `POST /v5/product/info/prices {"filter":{"product_id":[1179304145],"visibility":"ALL"},"limit":1}`},
			{tool: "find_price", args: `{"offer_id":"143210610"}`, want: `"product_id":1179304145`},
			{tool: "set_price", args: `{"product_id":1179304145,"fields":{"price":1300,"old_price":1600}}`, want: "committed",
				sent: `POST /v1/product/import/prices {"prices":[{"currency_code":"KZT","old_price":"1600","price":"1300","product_id":1179304145}]}`, left: `"currency_code":"KZT","min_price":"0.0000","old_price":"1600.0000","price":"1300.0000"`},
			{tool: "set_price", args: `{"product_id":1179304145,"fields":{"price":1}}`, want: "refused the change (200): price is too low", left: `"price":"1300.0000"`},
		}},
	{file: "jira.json", secrets: map[string]string{"login": "Zm9vQGV4YW1wbGUuY29tOnRva2Vu"}, header: [2]string{"Authorization", "Basic Zm9vQGV4YW1wbGUuY29tOnRva2Vu"},
		rec: `{"key":"SUP-15","fields":{"summary":"Печать","status":{"name":"To Do"},"assignee":null,"priority":{"name":"Medium"},"duedate":null,"updated":"2026-12-20T10:00:00.000+0500","description":"Печатает пустые листы.\n\nКабинет 12."}}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			fields := obj(rec, "fields")
			switch r.Method + " " + r.URL.Path {
			case "GET /rest/api/2/issue/SUP-15": // вторая версия отдаёт текст задачи строкой, третья — деревом
				reply(w, 200, rec)
			case "GET /rest/api/3/search/jql":
				reply(w, 200, map[string]any{"issues": []any{rec}, "isLast": true})
			case "GET /rest/api/3/issue/SUP-15/transitions":
				list := []any{}
				for _, x := range [][3]string{{"11", "В работу", "In Progress"}, {"12", "Вернуть в работу", "In Progress"}, {"31", "Готово", "Done"}, {"41", "Отклонить", "Rejected"}} {
					list = append(list, map[string]any{"id": x[0], "name": x[1], "to": map[string]any{"name": x[2]}})
				}
				reply(w, 200, map[string]any{"transitions": list})
			case "PUT /rest/api/3/issue/SUP-15":
				for k, v := range obj(body, "fields") {
					switch k {
					case "assignee":
						if id := obj(v)["id"]; id != nil {
							v = map[string]any{"accountId": id, "displayName": "Айгерим"}
						} else {
							v = nil
						}
					case "duedate": // поля нет на экране правки: 204, а не изменено
						continue
					}
					fields[k] = v
				}
				w.WriteHeader(204)
			case "POST /rest/api/3/issue/SUP-15/transitions":
				to := map[any]string{"11": "In Progress", "12": "In Progress", "31": "Done"}[obj(body, "transition")["id"]]
				if to == "" { // правила перехода не дали
					reply(w, 400, map[string]any{"errorMessages": []any{}, "errors": map[string]any{"resolution": "A resolution is required"}})
					return true
				}
				fields["status"] = map[string]any{"name": to}
				w.WriteHeader(204)
			default:
				return false
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_issue", args: `{"key":"SUP-15"}`, want: `"assignee":null`, sent: "GET /rest/api/2/issue/SUP-15?fields=summary%2Cstatus%2Cassignee%2Cpriority%2Cduedate%2Cupdated%2Cdescription"},
			{tool: "get_issue", args: `{"key":"SUP-15"}`, want: `"description":"Печатает пустые листы.\n\nКабинет 12."`},
			{tool: "find_issues", args: `{"jql":"project = SUP"}`, want: `"status":"To Do"`},
			{tool: "list_transitions", args: `{"key":"SUP-15"}`, want: `{"name":"Готово","status":"Done","transition":"31"}`},
			// Куда ведёт переход, сервер смотрит сам: статус, который назвал
			// агент, — то, что видит и разрешает человек.
			{tool: "move_issue", args: `{"key":"SUP-15","fields":{"status":"Closed"}}`, want: "list_transitions has nothing with status Closed now; it has: In Progress, Done, Rejected, so nothing was sent", left: `"name":"To Do"`},
			{tool: "move_issue", args: `{"key":"SUP-15","transition":"41","fields":{"status":"Done"}}`, want: "list_transitions has nothing with status Done, transition 41 now", left: `"name":"To Do"`},
			{tool: "move_issue", args: `{"key":"SUP-15","fields":{"status":"In Progress"}}`, want: "list_transitions has 2 of them with status In Progress, and which one to use is not said", left: `"name":"To Do"`},
			{tool: "move_issue", args: `{"key":"SUP-15","transition":"12","fields":{"status":"In Progress"}}`, want: "committed", sent: `POST /rest/api/3/issue/SUP-15/transitions {"transition":{"id":"12"}}`, left: `"name":"In Progress"`},
			{tool: "move_issue", args: `{"key":"SUP-15","fields":{"status":"Rejected"}}`, want: `jira refused the change (400): {"resolution":"A resolution is required"}`, left: `"name":"In Progress"`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"assignee":"5b10a2844c20165700ede21g"}}`, want: "committed",
				sent: `PUT /rest/api/3/issue/SUP-15 {"fields":{"assignee":{"id":"5b10a2844c20165700ede21g"}}}`, left: "5b10a2844c20165700ede21g"},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"assignee":null}}`, want: `"after":{"assignee":null},"before":{"assignee":"5b10a2844c20165700ede21g"},"outcome":"committed"`,
				sent: `PUT /rest/api/3/issue/SUP-15 {"fields":{"assignee":{"id":null}}}`, left: `"assignee":null`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"assignee":null,"duedate":null}}`, want: `"outcome":"unchanged"`, left: `"assignee":null`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"priority":null}}`, want: "priority: a string is expected, in quotes, not null", left: `"priority":{"name":"Medium"}`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"duedate":"2027-01-31"}}`, want: "it may ignore these fields", left: `"duedate":null`},
			{tool: "move_issue", args: `{"key":"SUP-15","fields":{"status":"Done"}}`, want: "committed", sent: `POST /rest/api/3/issue/SUP-15/transitions {"transition":{"id":"31"}}`, left: `"name":"Done"`},
			{tool: "move_issue", args: `{"key":"SUP-15","fields":{"status":"Done"}}`, want: `"outcome":"unchanged"`, left: `"name":"Done"`},
		}},
	{file: "yandex-tracker.json", secrets: map[string]string{"token": "y0_AgAAAAAtoken"}, values: map[string]string{"org": "1234567"}, header: [2]string{"Authorization", "OAuth y0_AgAAAAAtoken"},
		rec: `{"key":"SUP-15","version":7,"summary":"Печать","priority":{"id":"2","key":"minor","display":"Низкий"},"status":{"id":"1","key":"open","display":"Открыт"},"updatedAt":"2026-12-20T10:00:00.000+0000"}`,
		serve: func(w http.ResponseWriter, r *http.Request, body, rec map[string]any) bool {
			if r.Header.Get("X-Org-ID") != "1234567" {
				return false
			}
			bump := func() { v, _ := rec["version"].(json.Number).Int64(); rec["version"] = json.Number(fmt.Sprint(v + 1)) }
			switch r.Method + " " + r.URL.Path {
			case "GET /v3/issues/SUP-15":
				reply(w, 200, rec)
			case "POST /v3/issues/_search":
				reply(w, 200, []any{rec})
			case "GET /v3/issues/SUP-15/transitions":
				reply(w, 200, []any{map[string]any{"id": "close", "display": "Закрыть", "to": map[string]any{"key": "closed", "display": "Закрыт"}}})
			case "PATCH /v3/issues/SUP-15":
				if r.URL.Query().Get("version") != fmt.Sprint(rec["version"]) {
					reply(w, 409, map[string]any{"errors": map[string]any{}, "errorMessages": []any{"Версия задачи устарела"}, "statusCode": 409})
					return true
				}
				// Исполнитель — строкой (логин или номер), а в записи — объектом;
				// null очищает поле, и пустого в записи нет вовсе.
				for k, v := range body {
					switch who, isText := v.(string); {
					case v == nil:
						delete(rec, k)
					case k == "assignee" && isText:
						rec[k] = map[string]any{"id": who, "display": "Айгерим"}
					case k == "assignee":
						reply(w, 422, map[string]any{"errors": map[string]any{"assignee": "Некорректное значение"}, "errorMessages": []any{}, "statusCode": 422})
						return true
					default:
						set(rec, map[string]any{k: v})
					}
				}
				bump()
				reply(w, 200, rec)
			case "POST /v3/issues/SUP-15/transitions/close/_execute":
				rec["status"] = map[string]any{"key": "closed", "display": "Закрыт"}
				bump()
				reply(w, 200, []any{map[string]any{"id": "reopen", "to": map[string]any{"key": "open"}}})
			default:
				return false
			}
			return true
		},
		calls: []siteCall{
			{tool: "get_issue", args: `{"key":"SUP-15"}`, want: `"priority":"minor"`},
			{tool: "find_issues", args: `{"query":"Queue: SUP"}`, want: `{"records":[{"key":"SUP-15"`, sent: `POST /v3/issues/_search?perPage=50 {"query":"Queue: SUP"}`},
			{tool: "list_transitions", args: `{"key":"SUP-15"}`, want: `{"name":"Закрыть","status":"closed","transition":"close"}`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"priority":"critical","assignee":"1130000000000001","deadline":"2027-01-31"}}`, want: "committed",
				sent: `PATCH /v3/issues/SUP-15?version=7 {"assignee":"1130000000000001","deadline":"2027-01-31","priority":{"key":"critical"}}`, left: `"key":"critical"`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"assignee":null,"deadline":null}}`,
				want: `"after":{"assignee":null,"deadline":null},"before":{"assignee":"1130000000000001","deadline":"2027-01-31"},"outcome":"committed"`,
				sent: `PATCH /v3/issues/SUP-15?version=8 {"assignee":null,"deadline":null}`, left: `"version":9`},
			{tool: "update_issue", args: `{"key":"SUP-15","fields":{"deadline":null}}`, want: `"outcome":"unchanged"`, left: `"version":9`},
			{tool: "move_issue", args: `{"key":"SUP-15","transition":"reopen","fields":{"status":"closed"}}`, want: "list_transitions has nothing with status closed, transition reopen now; it has: closed", left: `"key":"open"`},
			{tool: "move_issue", args: `{"key":"SUP-15","fields":{"status":"closed"}}`, want: "committed", sent: "POST /v3/issues/SUP-15/transitions/close/_execute {}", left: `"key":"closed"`},
		}},
}

func TestReadySystems(t *testing.T) {
	const dir = "../../configs/systems"
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no ready descriptions: %v", err)
	}
	for _, f := range files {
		if !slices.ContainsFunc(sites, func(s site) bool { return s.file == filepath.Base(f) }) {
			t.Errorf("%s is not tested", f)
		}
	}
	for _, x := range sites {
		t.Run(strings.TrimSuffix(x.file, ".json"), func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, x.file))
			if err != nil {
				t.Fatal(err)
			}
			d := parse(t, string(raw))
			if d.Name+".json" != x.file || d.About == "" {
				t.Errorf("the name %q, about %q", d.Name, d.About)
			}
			for _, name := range d.names {
				if d.tools[name].about == "" {
					t.Errorf("%s says nothing of itself to the model", name)
				}
				if !slices.ContainsFunc(x.calls, func(c siteCall) bool { return c.tool == name }) {
					t.Errorf("%s is not tested", name)
				}
			}
			var rec map[string]any
			dec := json.NewDecoder(strings.NewReader(x.rec))
			dec.UseNumber()
			if err := dec.Decode(&rec); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var log []string // запросы, как их видит система
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				line := r.Method + " " + r.URL.RequestURI()
				var body map[string]any
				if r.Method != "GET" {
					body, _ = readBody(r)
					line += " " + jsonText(body)
				}
				log = append(log, line)
				if x.header[0] != "" && r.Header.Get(x.header[0]) != x.header[1] {
					reply(w, 401, map[string]any{"error": "no key"})
					return
				}
				if !x.serve(w, r, body, rec) {
					t.Errorf("the system does not know the request %s %v", line, r.Header)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			addr := Address{BaseURL: srv.URL, Secrets: map[string]string{}, Values: x.values}
			if x.file == "bitrix24.json" {
				addr.BaseURL += "/rest/1/{webhook}"
			}
			for name, v := range x.secrets {
				addr.Secrets[name] = secretFile(t, v)
			}
			if err := addr.Check(d); err != nil {
				t.Fatal(err)
			}
			r := newReceipts(t)
			s := New(quick(Config{Agent: "bot", Description: d, Address: addr, Limits: limits, ReceiptsPath: r.Path, HeadPath: r.Head, Key: r.Key, Gateway: r.Gateway}), nil)
			for _, c := range x.calls {
				mu.Lock()
				log = nil
				mu.Unlock()
				args := c.args
				if d.tools[c.tool].kind == kindUpdate {
					args = strings.TrimSuffix(args, "}") + `,"reason":"r"}`
				}
				text, _ := callTool(t, s, c.tool, args)
				if !strings.Contains(text, c.want) {
					t.Errorf("%s %s\n  answered %s\n  want     %s", c.tool, c.args, text, c.want)
				}
				mu.Lock()
				if c.sent != "" && !slices.Contains(log, c.sent) {
					t.Errorf("%s %s\n  sent %s\n  want %s", c.tool, c.args, strings.Join(log, "\n       "), c.sent)
				}
				if c.left != "" && !strings.Contains(jsonText(rec), c.left) {
					t.Errorf("%s %s: the record is %s\n  want %s", c.tool, c.args, jsonText(rec), c.left)
				}
				mu.Unlock()
			}
			for _, v := range x.secrets {
				if data, _ := os.ReadFile(r.Path); strings.Contains(string(data), v) {
					t.Errorf("the key is in the receipts")
				}
			}
		})
	}
}

// Пример описания в руководстве (docs/http-description.md) сервер берёт.
func TestGuideExample(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "docs", "http-description.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(text), "## The complete file\n")
	_, rest, _ = strings.Cut(rest, "```json\n")
	block, _, ends := strings.Cut(rest, "\n```\n")
	if !ok || !ends {
		t.Fatal("no example under «The complete file»")
	}
	d, err := Parse([]byte(block))
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Needs(); len(got) != 1 || got[0] != "token" || d.Name != "crm" {
		t.Errorf("%q needs %q", d.Name, got)
	}
}
