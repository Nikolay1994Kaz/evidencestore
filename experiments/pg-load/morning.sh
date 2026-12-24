#!/usr/bin/env bash
# morning.sh ИМЯ — итог долгого прогона: сверка по часам (окна внахлёст: пачка
# отпечатков ждёт до минуты), цепь квитанций, предел чтений, ход замеров.
. $HOME/es-load/stand/lib.sh; cd $W; n=$1; a=$(cat out/$n.from); b=$(cat out/$n.to); bad=0
u() { date -u -d @$1 +%FT%TZ; }
for ((t=a; t<b; t+=3600)); do e=$((t+3600 < b ? t+3600 : b))
  STEP=900 python3 -I $S/verify.py $(u $t) $(u $((e+70))) >out/$n.v.$t 2>&1; c=$?; [ $c = 0 ] || bad=1
  python3 -I - out/$n.v.$t $c "$(date -d @$t +%H:%M)" <<'P'
import json,sys
s=open(sys.argv[1]).read()
try:
    v=json.loads(s); a,g=v["приложение"],v["агенты"]
    print(sys.argv[3],"код",sys.argv[2],"транзакций",a["транзакций в базе"],"нет",a["нет в хранилище"],"изменений",a["изменений в базе"],a["в хранилище"],"| действий",g["действий в базе"],"нет",g["нет целиком в хранилище"],g["изменений в хранилище"],g["должно быть"],"| дважды",v["дважды в пачках"],v["агентам сказано"])
except ValueError: print(sys.argv[3],"код",sys.argv[2],s[-400:])
P
done
K=$(python3 -I -c 'import json;print([s for s in json.load(open("store.json"))["sources"] if s["name"]=="mcp"][0]["gateway_key"])')
$B/esreceipt verify -file mcp/receipts.jsonl -gateway-key $K 2>&1 | tail -4
python3 -I - $n $a <<'P'
import json,sys,datetime as dt,collections
n,a=sys.argv[1],int(sys.argv[2]); ts=lambda s: dt.datetime.fromisoformat(s[:26].rstrip("Z")+"+00:00").timestamp()
R=[json.loads(l) for l in open("mcp/receipts.jsonl")]; print("квитанций",len(R))
w=[];worst=0;ref=al=0
for r in R:
    b=r["body"]
    if b.get("agent")!="agent05" or ts(b["time"])<a: continue
    if b.get("outcome")=="read": t=ts(b["time"]); w.append((t,b["read"]["rows"])); worst=max(worst,sum(x for q,x in w if t-q<=3600)); w=[(q,x) for q,x in w if t-q<=3700]
    elif b.get("cause")=="read-limit": ref+=1; al+=bool(b.get("alerted"))
print("agent05: больше всего строк за любой час",worst,"из 2000; отказов",ref,"тревог",al)
print("чтений с квитанцией",sum(r["body"].get("outcome")=="read" for r in R))
S=[json.loads(l) for l in open("out/%s.samples"%n)]; H=collections.defaultdict(list)
for x in S: H[int((x["t"]-a)//3600)].append(x)
T=collections.defaultdict(list)
for l in open("out/%s.told"%n): x=json.loads(l); T[int((x["t"]-a)//3600)].append(x["ms"])
q=lambda v,p: sorted(v)[min(len(v)-1,int(len(v)*p))] if v else None
for h,v in sorted(H.items()):
    lag=[x["db"]["slot"]["lag"]/1e6 for x in v if x["db"]]; d=[x["disk"] for x in v if x.get("disk")][-1]
    print("час",h,"отставание МБ [50,99,макс]",[round(q(lag,p),2) for p in(.5,.99,1)],"RSS",{u:max(x["p_"+u]["rss"] for x in v if x["p_"+u]) for u in("store","db","mcp","esmcp")},"ядер сборщик %.2f"%(sum(x["p_db"]["cpu"] or 0 for x in v)/len(v)),"fd",v[-1]["p_db"]["fd"],v[-1]["p_esmcp"]["fd"],"база",v[-1]["db"] and v[-1]["db"]["db_mb"],"папки",d,"действие мс [50,95]",[q(T[h],.5),q(T[h],.95)])
print("перезапусков", {u:len({x["p_"+u]["pid"] for x in S if x["p_"+u]})-1 for u in("store","db","mcp","esmcp")}, "без ответа базы",sum(x["db"] is None for x in S),"из",len(S))
P
python3 -I -c 'import json,collections;print("тревоги:",dict(collections.Counter(s["kind"] for l in open("index/alerts.jsonl") for s in json.loads(l).get("signals",[]))))'
grep -h "^tps\|^latency average\|^number of failed" out/$n.app | paste - - - | cut -c1-200; echo "ИТОГ $bad"
