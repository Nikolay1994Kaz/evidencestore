package gateway

// СЕРВЕР, ПОДНЯТЫЙ ИЗ КОПИИ (DECISIONS, п. 149).
//
// Копия старше поломки: в файле квитанций шлюза цепочка кончается на K, а в
// хранилище улик от того же шлюза уже лежит N > K — их написал сервер, которого
// больше нет. Пойди шлюз дальше от K, он выдал бы те же номера K+1…N другим
// квитанциям: хранилище назвало бы каждую повтором или второй ветвью цепочки, а
// так выглядит подделка. Начни он молча новую цепочку — первая настоящая
// квитанция оказалась бы «поломанной» без причины и в пакете не открылась бы.
//
// Поэтому первой пишется метка (Chain.Restart) — квитанция с шагом restored,
// подписанная ключом шлюза: когда снята копия и на какой квитанции она
// кончается. prev метки — хэш этой квитанции, а номер — от часов: секунда
// подъёма, умноженная на миллион (restartSeq). Прежний сервер до него не дошёл, и
// другой сервер, поднятый раньше из той же копии, — тоже: больше миллиона
// квитанций в секунду не пишет ни один. Номера трёх серверов не пересекаются, а
// по номеру видно, когда поднимали. Цепочка идёт дальше от метки как обычно, seq
// на один больше.
//
// Вердикт хранилища на метку — «broken»: между K и ней у него лежат квитанции
// прежнего сервера, а каких-то он мог и не отправить. Новый вердикт не
// заведён: проверяющий пересчитывает его сам, и прежние esverify назвали бы
// такое хранилище лжецом. Меняется текст рядом с вердиктом (restoredProblem): он
// говорит, что было, а не «пропали, переставлены или подменены», и по нему же
// отчёт отличает метку (Verdict.Restored).
//
// Метка не отпущение: тот, у кого ключ шлюза, мог бы вынуть квитанции и
// написать её. Она лишь называет разрыв; что было в разрыве — у хранилища. И
// объясняет она только то, что новее копии: не хватает квитанций, которые в копии
// были, — это поломка, как любая другая (P-1117).

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// StepRestored — шаг метки; RestoredAction — её номер действия: имя, под
// которым все метки источника находятся одним запросом (subject_field action).
const (
	StepRestored   = "restored"
	RestoredAction = "restored"
)

// restartStep — сколько номеров приходится на секунду подъёма: столько квитанций
// в секунду не пишет ни один шлюз. Номера от часов — около 1,8·10^15, до MaxSeq
// (2^53 − 1) их хватает до 2255 года.
const restartStep = 1_000_000

// Restored — что говорит метка: сервер шлюза поднят из копии, снятой в Copied;
// последняя квитанция шлюза в ней — LastSeq (0 — ни одной).
type Restored struct {
	Copied  time.Time `json:"copied"`
	LastSeq uint64    `json:"last_seq"`
}

// restoredBody — тело метки.
type restoredBody struct {
	Restored *Restored `json:"restored"`
}

// restartSeq — номер метки сервера, поднятого в at, после квитанции с номером
// last: от часов, и всегда больше last (часы, при которых написан last, спешили —
// со следующей секунды после него).
func restartSeq(last uint64, at time.Time) (uint64, error) {
	base := uint64(max(at.Unix(), 0)) * restartStep
	if base <= last {
		base = (last/restartStep + 1) * restartStep
	}
	if base >= MaxSeq {
		return 0, fmt.Errorf("gateway: the chain has reached seq %d, and there are no numbers left for a restored one", last)
	}
	return base + 1, nil
}

// RestoredOf — квитанция r — метка о сервере, поднятом из копии. Шаг с таким
// именем бывает и у чужого шлюза о своём деле, поэтому сверяется и форма:
// номер, prev и время — те, какие метке ставит Restart.
func RestoredOf(r Receipt) (Restored, bool) {
	if r.Step != StepRestored {
		return Restored{}, false
	}
	var b restoredBody
	if json.Unmarshal(r.Body, &b) != nil || b.Restored == nil || b.Restored.Copied.IsZero() {
		return Restored{}, false
	}
	seq, err := restartSeq(b.Restored.LastSeq, r.Time)
	if err != nil || r.Seq != seq || !b.Restored.marks(r.Seq, r.Prev) {
		return Restored{}, false
	}
	return *b.Restored, true
}

// isMark — квитанция r — метка о сервере, поднятом из копии.
func isMark(r Receipt) bool {
	_, ok := RestoredOf(r)
	return ok
}

// marks — номер seq и prev — такие, какие бывают у метки о копии rest: то, что
// видно и без тела квитанции. Номер — от часов: секунда подъёма не раньше копии, и
// обычной квитанции (номера от единицы) такой номер не достанется.
func (rest Restored) marks(seq uint64, prev string) bool {
	return seq%restartStep == 1 && seq > rest.LastSeq && !time.Unix(int64(seq/restartStep), 0).Before(rest.Copied) &&
		(prev == Genesis) == (rest.LastSeq == 0)
}

// restoredProblem — текст вердикта о метке rest после квитанции last. Он
// открыт в листе навсегда: в нём только номера и время копии. По нему же видно,
// объясняет ли метка разрыв (copied).
func restoredProblem(r Receipt, rest Restored, last receiptLink) string {
	between := ""
	switch {
	case last.seq > rest.LastSeq:
		between = fmt.Sprintf(": receipts %d to %d%s", rest.LastSeq+1, last.seq, newerHere)
	case last.seq < rest.LastSeq:
		between = fmt.Sprintf(": receipts %d to %d have not come here, and they were in that copy", last.seq+1, rest.LastSeq)
	case r.Prev != last.hash:
		between = fmt.Sprintf(": its receipt %d is not the one that is here", rest.LastSeq)
	}
	return fmt.Sprintf("%s%s; the chain goes on at seq %d. Receipts written after seq %d and not sent before the failure, if any, are lost",
		rest.text(), between, r.Seq, max(last.seq, rest.LastSeq))
}

// text — что метка говорит сама, без того, что у читающего было до неё.
func (rest Restored) text() string {
	ends := fmt.Sprintf("ends at its seq %d", rest.LastSeq)
	if rest.LastSeq == 0 {
		ends = "holds none of its receipts"
	}
	return RestoredText + rest.Copied.UTC().Format(time.RFC3339) + ", which " + ends
}

// RestoredText — начало текста вердикта о метке: по нему отчёт отличает её от
// прочих поломок цепочки.
const RestoredText = "the server of this gateway was restored from a copy of "

// newerHere — слова о квитанциях, которых в копии нет, потому что они новее неё.
const newerHere = " are here and not on that server"

// copied — о какой копии говорит текст вердикта (restoredProblem). ok — перед
// меткой не хватает разве что квитанций новее копии: между её концом и меткой текст
// не называет ничего или называет только их.
func (v Verdict) copied() (rest Restored, ok bool) {
	said, _ := strings.CutPrefix(v.Problem, RestoredText)
	at, ends, _ := strings.Cut(said, ", which ")
	var err error
	if rest.Copied, err = time.Parse(time.RFC3339, at); err != nil {
		return Restored{}, false
	}
	fmt.Sscanf(ends, "ends at its seq %d", &rest.LastSeq)
	after, ok := strings.CutPrefix(v.Problem, rest.text())
	between, _, _ := strings.Cut(after, ";")
	return rest, ok && (between == "" || strings.HasSuffix(between, newerHere))
}

// Restored — вердикт о метке, перед которой не хватает разве что квитанций новее
// копии. Цепочка перед ней разорвана, и целой записью она не считается (Clean):
// каких-то квитанций прежнего сервера могло и не дойти. Но это не подделка: разрыв
// назвал сам шлюз, под своей подписью.
//
// Без тела квитанции (в пакете оно закрыто) это слово хранилища, и верят ему,
// только если номер — такой, какой бывает у метки (P-1117).
func (v Verdict) Restored() bool {
	rest, ok := v.copied()
	return ok && v.Link == LinkBroken && v.HashOK && v.Signature == SigValid && rest.marks(v.Seq, v.PrevHash)
}

// CheckRestored — вердикт v, который говорит о подъёме из копии, — о квитанции r:
// она это и говорит, с тем же временем копии и той же последней квитанцией. Слово
// вердикта ничего не стоит без неё: хранилище назвало бы так любой разрыв.
func CheckRestored(v Verdict, r Receipt) error {
	said, ok := v.copied()
	if !ok {
		return nil
	}
	if rest, ok := RestoredOf(r); !ok || !rest.Copied.Equal(said.Copied) || rest.LastSeq != said.LastSeq {
		return errors.New("the store's verdict says that the server of the gateway was restored from a copy, and the receipt does not say that: the verdict is false")
	}
	return nil
}

// Continues — перед меткой r ничего не вынуто: прочитанное до неё кончается
// там же, где копия, или новее её (квитанции прежнего сервера тоже здесь), или
// метка — первая. Зовётся до Check. Так метку, у которой вердикт «broken» —
// только о номере, отличают от той, перед которой квитанций не хватает.
func (t *ReceiptTracker) Continues(r Receipt) bool {
	rest, ok := RestoredOf(r)
	if !ok {
		return false
	}
	last, seen := t.last[r.Gateway]
	return !seen || rest.follows(r.Prev, last)
}

// follows — между квитанцией last и меткой о копии rest (её prev — prev) не
// хватает разве что квитанций новее копии.
func (rest Restored) follows(prev string, last receiptLink) bool {
	return prev == last.hash || last.seq > rest.LastSeq
}

// Follows — то же по вердиктам: hash и seq — последняя принятая перед меткой
// квитанция того же шлюза. Так пакет по источнику сверяет вердикт о закрытой метке.
func (v Verdict) Follows(hash string, seq uint64) bool {
	rest, ok := v.copied()
	return !ok || rest.follows(v.PrevHash, receiptLink{hash: hash, seq: seq})
}
