#!/usr/bin/python3 -I
# Копии офисного сервера evidencestore и сервер из копии (DECISIONS, п. 149).
#
# Ставит программу install-backup.sh (install.sh --backup ПАПКА) — в
# /usr/local/bin/esbackup: ночной копии папка выпуска не нужна. Сервер из копии
# поднимает install.sh --restore ФАЙЛ, из папки выпуска.
#
# Копия снимается на ходу. Шлюз, серверы и страницы работают; чат замирает на
# мгновение (docker pause); хранилище улик и сборщики стоят, пока копируются их
# папки: людей они не держат, а сборщик дошлёт. Кого и как трогать — в одном месте,
# в таблице FOLDERS.
#
# Копия — tar, сжатый gzip, а с паролем — ещё и gpg: файлы под своими именами,
# первым HEADER.json, последним MANIFEST.json — список всего с SHA-256. Прочитать
# её можно и руками: gpg -d ФАЙЛ | tar xz. Своё имя файл получает, только когда
# прочитан обратно и сверен со списком, и только тогда удаляются старые.
#
# Сервер из копии старше сервера, которого больше нет: сборщики и цепочки
# квитанций об этом узнают до первого запуска (escollect -restored,
# esreceipt restored), и разрыв в журнале назван, а не выглядит подделкой.
import argparse, calendar, collections, concurrent.futures, contextlib, errno, fcntl, fnmatch, getpass, glob, grp, hashlib, io, json, os, pwd
import re, resource, shlex, shutil, signal, socket, ssl, stat, subprocess, sys, tarfile, tempfile, time, traceback, urllib.request, zlib

HELP = """Copies of the office server of evidencestore. The timer makes one every night.

  sudo esbackup now           a copy now
  sudo esbackup status        when the last copy was made, and whether it is whole
  sudo esbackup check FILE [--password-file FILE]
                              reads a copy through and compares it with its own list

The folder, the hour, the password: sudo ./install.sh --backup FOLDER. A server
from a copy: sudo ./install.sh --restore FILE. Both in the folder of the release.
"""

INSTALL_HELP = """Copies of the office server of evidencestore, one every night, and a server
back from a copy.

  sudo ./install-backup.sh --folder /mnt/backup
        a copy now, and one every night (the same: ./install.sh --backup /mnt/backup)
  sudo ./install-backup.sh --restore FILE
        on a clean machine: the server as this copy has it (the same:
        ./install.sh --restore FILE)
  sudo ./install-backup.sh --remove
        no more copies; those that are there stay

In a copy: the people and their tokens, the rules, the settings, the keys, the
certificate, the receipts, the evidence store, the conversations and documents of
the chat. Not in it: the programs (the release has them), the databases agents
work with, the office's own model.

The gateway, the servers and the pages work while a copy is made; the chat stands
still for a moment. The evidence store and its collectors are stopped while their
folders are copied: nobody waits for them, and nothing is lost.

  --folder DIR
        where the copies go: an existing folder on another disk, or a mounted
        folder of another machine. A copy on the server's own disk dies with it.
        When that disk is not mounted, no copy is made: it would land on another.
  --keep N
        how many copies stay (14). The oldest is deleted only after a new one
        was read back and found whole.
  --at HH:MM
        when, every day (03:00).
  --password-file FILE
        encrypt the copies with the password in the first line of FILE (gpg,
        AES-256). Without a password whoever reads a copy has the keys of the
        server and everything private in it. This machine keeps the password in
        /etc/evidencestore/backup.password; keep it in another place too, because
        no copy opens without it. With --restore: the password of that copy;
        left out, it is asked for.
  --no-password
        do not encrypt any more, and forget the password. The copies made with it
        still open only with it.
  --restore FILE
        this machine becomes the server of the copy. It has to be clean of
        evidencestore, and the old server has to be off for good.
  --plan
        with --restore: read the copy through, say what is in it and stop.
  --yes
        with --restore: do not ask.
  --bin DIR
        the folder with the programs; the folder of this script by default.

Given again, a parameter replaces what the previous run recorded; left out, it
stays. A copy now: sudo esbackup now. The log: journalctl -u esbackup.
"""

ETC, VAR, UNITS, BIN = "/etc/evidencestore", "/var/lib/evidencestore", "/etc/systemd/system", "/usr/local/bin"
CONF, PASSWORD, OWN, LAST = ETC + "/backup.json", ETC + "/backup.password", VAR + "/backup", VAR + "/backup/last.json"
LEFT = OWN + "/restored.txt"  # что после подъёма из копии осталось человеку
HELD, LOCK = "/run/esbackup.held", "/run/esbackup.lock"
PROGRAMS = ("esgate", "esview", "esreceipt", "esmcp", "esapprove", "evidencestore", "escollect", "esverify", "esundo", "eswitness")
FORMAT, CHUNK, SPARE = 1, 1 << 20, 1 << 30  # SPARE — столько места остаётся на диске, где работает сервер
OLD = 2 * 86400  # копия старше двух суток: ночь пропущена

# КАК КОПИРУЕТСЯ ПАПКА /var/lib/evidencestore — всё здесь; новая служба — новая
# строка. Чего в таблице нет, то копируется на ходу, как есть: файл, который
# программа заменяет целиком, — каким его открыли, дописываемый (*.jsonl) — до
# последней целой строки, а квитанции и головы цепочек — вместе (Logs).
#   stop    служба (who — маска имени) стоит, пока папка копируется. Сборщики —
#           раньше хранилища: что они прочитали, есть в копии квитанций;
#   pause   контейнер who замирает, пока рядом ложится снимок папки; базы SQLite
#           в снимке потом проверяются. later — папки, где файл после записи не
#           меняется: они копируются после снимка, без остановки;
#   empty   не копируется, на новой машине папка пустая, с тем же владельцем.
# skip — чего в папке не берём, why — почему: это написано в списке копии.
Folder = collections.namedtuple("Folder", "path how who skip later why", defaults=("", (), (), ""))
FOLDERS = (
    Folder("escollect", "stop", "escollect*"),
    Folder("store", "stop", "esstore"),
    Folder("chat", "pause", "evidencestore-chat", ("cache/embedding", "cache/whisper", "cache/tiktoken"), ("uploads",), "comes with the image of the chat"),
    Folder("monitoring/grafana", "pause", "evidencestore-grafana"),
    Folder("monitoring/metrics", "empty", why="numbers for the graphs, not evidence: they start anew"),
    Folder("backup", "empty", why="the copies' own"),
)


class Problem(Exception):
    """Причина словами: она на экране, в журнале и в --status."""


def say(text):
    print(text, flush=True)


def stop(text):
    sys.exit("esbackup: " + text)


def command(*a, timeout=120):
    try:
        p = subprocess.run(a, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def load(path, default=None):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def save(path, value, mode=0o600):
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=1) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def when(t):
    return calendar.timegm(time.strptime(t, "%Y-%m-%dT%H:%M:%SZ"))


def shown(t):
    return t[:16].replace("T", " ") + " UTC"


def amount(n):
    for unit, size in (("GB", 1 << 30), ("MB", 1 << 20)):
        if n >= size:
            return "%.*f %s" % (n < 10 * size, n / size, unit)
    return "%d KB" % -(-n // 1024)


def within(path, *tops):
    return any(path == t or path.startswith(t + "/") for t in tops)


def free(path):
    v = os.statvfs(path)
    return v.f_bavail * v.f_frsize


# ---- диски

def disks(path):
    """Диски, на которых лежит path. Пусто — сеть, память или не узнать."""
    rc, said = command("findmnt", "-nro", "SOURCE,FSTYPE", "-T", path)
    source, _, kind = said.partition(" ")
    if rc != 0:
        return set()
    if kind == "zfs":
        return {source.split("/")[0]}
    source = source.split("[")[0]
    if not source.startswith("/dev/"):
        return set()
    rc, said = command("lsblk", "-nslo", "NAME,TYPE", source)
    return {line.split()[0] for line in said.splitlines() if line.split()[1:] == ["disk"]} if rc == 0 else {source}


def one_disk(a, b):
    return os.stat(a).st_dev == os.stat(b).st_dev or bool(disks(a) & disks(b))


def mount_of(path):
    """Точка монтирования, под которой лежит path."""
    rc, said = command("findmnt", "-nlo", "TARGET", "-T", path)
    return said.splitlines()[-1] if rc == 0 and said else ""


def usable(conf):
    """Папка копий на месте и под той же точкой монтирования, что при --folder.
    Ночью она не заводится: пропавшая — диск, который не подключён, и копии легли
    бы на системный."""
    folder, was = conf["folder"], conf.get("mount")
    if not os.path.isdir(folder):
        raise Problem("no folder %s: is its disk connected?" % folder)
    now = mount_of(folder)
    if was and now != was:
        raise Problem("%s was on the disk mounted at %s and is on the one mounted at %s now: is its disk connected? If the folder is to stay there: sudo ./install.sh --backup %s" % (folder, was, now, shlex.quote(folder)))
    if not os.access(folder, os.W_OK | os.X_OK):
        raise Problem("%s cannot be written to" % folder)


# ---- пароль

def need_gpg():
    if not shutil.which("gpg"):
        raise Problem("a copy with a password needs gpg on this machine (Debian, Ubuntu: apt install gnupg)")


def password_of(path):
    """Пароль — первая строка файла, без метки порядка байтов и конца строки
    Windows: на бумаге их нет, а набирать его будут с бумаги."""
    need_gpg()
    try:
        with open(path, "rb") as f:
            text = f.read(4096)
        st = os.stat(path)
    except OSError as e:
        raise Problem("the file with the password, %s: %s" % (path, e.strerror))
    if b"\0" in text:
        raise Problem("%s is not plain text: Windows wrote it as UTF-16, and gpg would take only its beginning. Make the file on this machine: (umask 077; cat >%s), then the password, Enter and Ctrl-D" % (path, path))
    line = text.removeprefix(b"\xef\xbb\xbf").split(b"\n")[0].rstrip(b"\r")
    if len(line) < 12:
        raise Problem("the password in the first line of %s is shorter than 12 characters. A new one: (umask 077; openssl rand -base64 24 >%s)" % (path, path))
    if st.st_mode & 0o077:
        raise Problem("others than its owner may read the file with the password: chmod 600 %s" % path)
    return line


def password_for(copy, named):
    """Пароль копии: из названного файла, а файл не назван — с клавиатуры."""
    with contextlib.suppress(OSError), open(copy, "rb") as f:
        if f.read(2) in (b"\x1f\x8b", b""):
            return b""  # не зашифрована
        if named:
            return password_of(named)
        need_gpg()
        if sys.stdin.isatty():
            word = getpass.getpass("The password of this copy: ").encode()
            if len(word) < 12:
                raise Problem("the password does not open %s: every password of a copy has 12 characters or more" % copy)
            return word
    return b""  # чего нет, скажет In


# ---- файл копии: tar → gzip → gpg

@contextlib.contextmanager
def gpg(args, password, **streams):
    """gpg со своей пустой папкой: ни ключей, ни настроек root копия не касается.
    Пароль он получает по трубе."""
    home = tempfile.mkdtemp(prefix="esbackup-gpg-", dir="/run" if os.access("/run", os.W_OK) else None)
    word, w = os.pipe()
    os.write(w, password + b"\n")
    os.close(w)
    p = subprocess.Popen(["gpg", "--homedir", home, "--no-options", "--batch", "--yes", "--quiet", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", str(word)] + args,
                         stderr=subprocess.PIPE, env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}, pass_fds=(word,), **streams)
    os.close(word)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.kill()
        p.wait()
        for f in (p.stdin, p.stdout, p.stderr):
            with contextlib.suppress(OSError):
                f and f.close()
        command("gpgconf", "--homedir", home, "--kill", "all")
        shutil.rmtree(home, ignore_errors=True)


def pack(chunk):
    """Кусок — свой член gzip. Что не сжимается (хранилище зашифровано), ложится как есть."""
    head = chunk[:32768]
    c = zlib.compressobj(1 if len(zlib.compress(head, 1)) < 0.9 * len(head) else 0, zlib.DEFLATED, 31)
    return c.compress(chunk) + c.flush()


class Out:
    """Куда пишет tar: куски сжимаются в несколько потоков и ложатся по порядку."""

    def __init__(self, path, password, scope):
        self.folder, self.buf, self.queue, self.failed = os.path.dirname(path), bytearray(), collections.deque(), False
        self.f = scope.enter_context(open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb", buffering=0))
        # На диске, где работает сервер, копия не занимает последнее место.
        self.spare = SPARE if os.stat(self.folder).st_dev in [os.stat(d).st_dev for d in ("/", ETC, VAR)] else 0
        self.pool = scope.enter_context(concurrent.futures.ThreadPoolExecutor(min(4, os.cpu_count() or 1)))
        self.gpg = None
        if password:
            self.gpg = scope.enter_context(gpg(["--symmetric", "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512", "--s2k-count", "65011712",
                                                "--compress-algo", "none", "--output", "-"], password, stdin=subprocess.PIPE, stdout=self.f))

    def write(self, data):
        # После отказа tar, закрываясь, пишет свой остаток: причина уже названа.
        self.buf += b"" if self.failed else data
        while len(self.buf) >= CHUNK:
            self.put(bytes(self.buf[:CHUNK]))
            del self.buf[:CHUNK]
        return len(data)

    def put(self, chunk):
        self.queue.append(self.pool.submit(pack, chunk))
        if len(self.queue) > 8:
            self.next()

    def next(self):
        data = self.queue.popleft().result()
        try:
            self.lay(data)
        except BaseException:
            self.failed = True
            self.buf.clear()
            raise

    def lay(self, data):
        if self.spare and free(self.folder) < self.spare:
            raise OSError(errno.ENOSPC, "")
        if self.gpg:
            try:
                return self.gpg.stdin.write(data)
            except BrokenPipeError:
                return self.finish_gpg()
        data = memoryview(data)
        while data:  # перед самым концом места write кладёт только часть
            data = data[self.f.write(data):]

    def finish_gpg(self):
        said = self.gpg.communicate()[1].decode("utf-8", "replace").strip()
        if self.gpg.returncode != 0:
            if "No space left" in said or free(self.folder) < CHUNK:
                raise OSError(errno.ENOSPC, "")
            raise Problem("gpg did not encrypt the copy: " + said[-300:])

    def finish(self):
        if self.buf:
            self.put(bytes(self.buf))
        while self.queue:
            self.next()
        if self.gpg:
            self.finish_gpg()
        os.fsync(self.f.fileno())
        # Обратно копия читается с диска, а не из памяти.
        os.posix_fadvise(self.f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


class In:
    """Копия обратно. Обрыв, порча и чужой пароль — Problem."""

    def __init__(self, path, password, scope):
        self.path, self.buf, self.z, self.end, self.gpg = path, bytearray(), None, False, None
        try:
            # Без буфера: gpg читает тот же дескриптор, и seek ниже должен дойти до него.
            self.f = scope.enter_context(open(path, "rb", buffering=0))
        except OSError as e:
            raise Problem("%s: %s" % (path, e.strerror))
        head = self.f.read(2)
        self.f.seek(0)
        if head == b"\x1f\x8b":
            self.src = self.f
            return
        if not head:
            raise Problem("%s is empty: the copy did not get there" % path)
        if not password:
            raise Problem("%s is encrypted, or it is not a copy of an office server: --password-file FILE names the file with its password" % path)
        self.gpg = scope.enter_context(gpg(["--decrypt"], password, stdin=self.f, stdout=subprocess.PIPE))
        self.src = self.gpg.stdout

    def damaged(self, why=""):
        return Problem("%s is damaged: it was cut off or changed after it was made%s" % (self.path, why))

    def more(self):
        raw = self.src.read(CHUNK)
        if not raw:
            # Целость зашифрованного gpg знает только в конце.
            said = self.gpg.stderr.read() if self.gpg else b""
            if self.gpg and self.gpg.wait() != 0 and b"Bad session key" in said:
                raise Problem("the password does not open %s, or its first bytes are damaged" % self.path)
            if self.gpg and self.gpg.returncode != 0 or self.z is not None:
                raise self.damaged(" (%s)" % said.decode("utf-8", "replace").strip()[-200:].replace("\n", "; ") if said else "")
            self.end = True
        while raw:
            self.z = self.z or zlib.decompressobj(31)
            try:
                self.buf += self.z.decompress(raw)
            except zlib.error:
                raise self.damaged()
            raw = b""
            if self.z.eof:
                raw, self.z = self.z.unused_data, None

    def read(self, n):
        while len(self.buf) < n and not self.end:
            self.more()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def digest(path):
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        while data := f.read(CHUNK):
            sha.update(data)
    return sha.hexdigest()


def scan(path, password, begin=None, put=None):
    """Читает копию целиком и сверяет её с её же списком: (HEADER, MANIFEST).
    begin(header) зовётся до первого файла; put(имя, вид, ссылка) — куда лечь
    файлу. Верить прочитанному можно, только когда scan вернулся."""
    with contextlib.ExitStack() as scope:
        src = In(path, password, scope)
        seen, header, manifest = {}, None, None
        try:
            with tarfile.open(fileobj=src, mode="r|", bufsize=CHUNK) as tar:
                for m in tar:
                    if manifest is not None or m.name in seen:
                        raise src.damaged()
                    if header is None or m.name == "MANIFEST.json":
                        try:
                            v = json.loads(tar.extractfile(m).read()) if m.isreg() and m.name in ("HEADER.json", "MANIFEST.json") else {}
                        except ValueError:
                            raise src.damaged()
                        if header is not None:
                            manifest = v
                            continue
                        if not isinstance(v, dict) or "format" not in v:
                            raise Problem("%s is not a copy of an office server" % path)
                        if v["format"] != FORMAT:
                            raise Problem("%s is a copy of another format (%s): take the folder of the release that made it, %s, or of a later one" % (path, v["format"], v.get("version")))
                        header = v
                        if begin:
                            begin(header)
                        continue
                    kind = "file" if m.isreg() else "dir" if m.isdir() else "link" if m.issym() else ""
                    if not kind or os.path.normpath(m.name) != m.name or not within("/" + m.name, ETC, VAR, UNITS):
                        raise src.damaged()
                    out = put(m.name, kind, m.linkname) if put else None
                    if kind != "file":
                        seen[m.name] = [kind, 0, m.linkname]
                        continue
                    sha, f = hashlib.sha256(), tar.extractfile(m)
                    with out or contextlib.nullcontext():
                        while data := f.read(CHUNK):
                            sha.update(data)
                            if out:
                                out.write(data)
                    seen[m.name] = [kind, m.size, sha.hexdigest()]
        except (tarfile.TarError, EOFError):
            raise src.damaged()
        while src.read(CHUNK):
            pass
        if manifest is None or {f["path"]: [f["type"], f.get("size", 0), f.get("sha256") or f.get("target", "")] for f in manifest["files"]} != seen:
            raise src.damaged()
        return header, manifest


# ---- что копировать

def tree(top, skip=()):
    """Всё в папке по порядку, сама папка — раньше того, что в ней. Ссылка,
    которая ведёт за пределы папок сервера, — то, на что она ведёт: на новой
    машине там ничего не будет."""
    todo, been = [top], set()
    while todo:
        path = todo.pop()
        if path in skip:
            continue
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) and not within(os.path.realpath(path), ETC, VAR) and os.path.exists(path):
                to = os.stat(path)
                if not stat.S_ISDIR(to.st_mode) or (to.st_dev, to.st_ino) not in been:
                    been.add((to.st_dev, to.st_ino))
                    st = to
            names = sorted(os.listdir(path), reverse=True) if stat.S_ISDIR(st.st_mode) else ()
        except FileNotFoundError:
            continue  # временный файл, или его заменили: новый — под тем же именем
        yield path, st
        todo += [os.path.join(path, n) for n in names]


def rows(how):
    return [r for r in FOLDERS if r.how == how and os.path.isdir(VAR + "/" + r.path)]


def under(row, names=("",)):
    return [os.path.normpath("%s/%s/%s" % (VAR, row.path, n)) for n in names]


def whole_lines(f, size):
    """Докуда в файле целые строки: дописывают его и сейчас."""
    while size > 0:
        start = max(0, size - 65536)
        i = os.pread(f.fileno(), size - start, start).rfind(b"\n")
        if i >= 0:
            return start + i + 1
        size = start
    return 0


def must_parse(path):
    """Настройки и состояния программ: с таким файлом, который не читается,
    служба не поднимется ни здесь, ни из копии."""
    return path.endswith(".json") and not any(within(path, *under(r)) for r in FOLDERS if r.how != "stop")


class Hashed:
    """Файл, который считает SHA-256 того, что из него прочли."""

    def __init__(self, f):
        self.f, self.sha = f, hashlib.sha256()

    def read(self, n):
        data = self.f.read(n)
        self.sha.update(data)
        return data


class Taking:
    """Что легло в копию: tar и список к нему."""

    def __init__(self, tar):
        self.tar, self.files, self.names, self.owners = tar, [], set(), {}

    def owner(self, get, n):
        if (get, n) not in self.owners:
            try:
                self.owners[get, n] = get(n)[0]
            except KeyError:
                self.owners[get, n] = None  # имени нет: в контейнере оно своё
        return self.owners[get, n]

    def add(self, path, st, kind, content=None, size=0, target=""):
        m = tarfile.TarInfo(path[1:])
        m.type = {"file": tarfile.REGTYPE, "dir": tarfile.DIRTYPE, "link": tarfile.SYMTYPE}[kind]
        m.mode, m.uid, m.gid, m.mtime, m.size, m.linkname = stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, int(st.st_mtime), size, target
        user, group = self.owner(pwd.getpwuid, st.st_uid), self.owner(grp.getgrgid, st.st_gid)
        m.uname, m.gname = user or "", group or ""
        content = Hashed(content)
        self.tar.addfile(m, content if kind == "file" else None)
        self.names.add(path)
        f = {"path": path[1:], "type": kind, "mode": m.mode, "user": user, "group": group, "uid": st.st_uid, "gid": st.st_gid, "mtime": st.st_mtime_ns}
        f.update({"size": size, "sha256": content.sha.hexdigest()} if kind == "file" else {"target": target} if kind == "link" else {})
        self.files.append(f)

    def data(self, path, st, data):
        self.add(path, st, "file", io.BytesIO(data), len(data))

    def one(self, path, st, cut=False):
        """Файл, папка или ссылка как есть; cut — дописываемый, до целой строки."""
        if path in self.names:
            return
        if stat.S_ISDIR(st.st_mode):
            return self.add(path, st, "dir")
        if stat.S_ISLNK(st.st_mode):
            return self.add(path, st, "link", target=os.readlink(path))
        if not stat.S_ISREG(st.st_mode):
            return  # сокет
        for last in (False, False, False, True):
            try:
                f = open(path, "rb")
            except FileNotFoundError:
                return
            with f:
                st = os.fstat(f.fileno())
                if cut and ".jsonl" in os.path.basename(path):
                    return self.add(path, st, "file", f, whole_lines(f, st.st_size))
                if st.st_size > 16 * CHUNK:
                    return self.add(path, st, "file", f, st.st_size)
                data = f.read()
            try:
                if must_parse(path):
                    json.loads(data.decode("utf-8-sig"))
                return self.data(path, st, data)
            except ValueError as e:
                # Правят прямо сейчас — дочитаем; нет — копия с ним не поднимется.
                if last:
                    raise Problem("%s is not valid JSON (%s): correct it or take it away. Its service would not start again either" % (path, e))
                time.sleep(0.5)

    def folder(self, top, skip=(), cut=False):
        for path, st in tree(top, skip):
            self.one(path, st, cut)


class Logs:
    """Квитанции и головы цепочек, которые программы пишут и сейчас. Файлы
    квитанций открыты все сразу, до двух одинаковых списков подряд: поворот файла
    посреди копии не теряет строк и не повторяет. Головы читаются между двумя
    такими списками, а квитанции — после них: голова файла не новее."""

    def __init__(self, scope):
        self.scope, self.open, self.path, self.dirs = scope, {}, {}, {"receipts": [], "keys": []}
        rest = [p for r in FOLDERS for p in under(r)]
        for path, st in tree(VAR, rest):
            if stat.S_ISDIR(st.st_mode) and os.path.basename(path) in self.dirs:
                self.dirs[os.path.basename(path)].append(path)

    def mine(self, path, st):
        """Этот файл кладёт Logs, а не общий проход."""
        folder, name = os.path.split(path)
        return not stat.S_ISDIR(st.st_mode) and (folder in self.dirs["keys"] or folder in self.dirs["receipts"] and ".jsonl" in name)

    def names(self, kind, part=""):
        return [d + "/" + n for d in self.dirs[kind] for n in sorted(os.listdir(d)) if part in n and os.path.isfile(d + "/" + n)]

    def hold(self):
        for _ in range(100):
            now, new = {}, False
            for path in self.names("receipts", ".jsonl"):
                try:
                    f = open(path, "rb")
                except FileNotFoundError:
                    new = True
                    break
                st = os.fstat(f.fileno())
                now[st.st_dev, st.st_ino] = path
                if (st.st_dev, st.st_ino) in self.open:
                    f.close()
                else:
                    self.open[st.st_dev, st.st_ino], new = self.scope.enter_context(f), True
            if not new:
                self.path.update(now)
                return now
        raise Problem("the receipts files change their names faster than they are read: " + ", ".join(self.dirs["receipts"]))

    def heads(self):
        while True:
            now, got = self.hold(), []
            for path in self.names("keys"):
                with contextlib.suppress(FileNotFoundError), open(path, "rb") as f:
                    got.append((path, os.fstat(f.fileno()), f.read()))
            if self.hold() == now:
                return now, got

    def into(self, t):
        now, heads = self.heads()
        for path, st, data in heads:
            t.data(path, st, data)
        for key, f in self.open.items():
            path, st = self.path[key], os.fstat(f.fileno())
            if key not in now and path in now.values():
                # Повёрнут и уже удалён, пока шла копия: имя — какое дал бы шлюз.
                path += time.strftime(".%Y%m%d-%H%M%S", time.gmtime(st.st_mtime))
            t.add(path, st, "file", f, whole_lines(f, st.st_size))


# ---- кого копия останавливает

def held():
    return load(HELD, [])


def hold(kind, names):
    """Записать, кого останавливаем, — и только потом остановить: убитую на
    середине копию доделывает resume."""
    if not names:
        return
    save(HELD, held() + [[kind, n, time.time()] for n in names])
    rc, said = command("systemctl", "stop", *names, timeout=300) if kind == "unit" else command("docker", "pause", *names)
    if rc != 0:
        raise Problem("%s could not be stopped for the copy: %s" % (", ".join(names), said[-300:]))


def release(stood=None):
    """Возвращает всех, кого копия остановила: сперва последних. Кто не вернулся
    — в ответе."""
    left = []
    for kind, name, since in reversed(held()):
        if kind == "unit":
            command("systemctl", "reset-failed", name)  # счётчик частых запусков считает и наши
            rc, said = command("systemctl", "start", name, timeout=300)
        else:
            rc, said = command("docker", "unpause", name)
            rc = rc if "is paused" in command("docker", "inspect", "-f", "{{if .State.Paused}}is paused{{end}}", name)[1] else 0
        if rc != 0:
            left.append("%s did not start again after the copy: %s" % (name, said[-300:]))
        if stood is not None:
            stood[name.replace(".service", "")] = round(time.time() - since, 1)
    with contextlib.suppress(FileNotFoundError):
        os.remove(HELD)
    return left


def running(mask):
    """Работающие службы по маске имени."""
    rc, said = command("systemctl", "list-units", "--plain", "--no-legend", "--state=active,activating,reloading", mask + ".service")
    return [line.split()[0] for line in said.splitlines() if line.strip()] if rc == 0 else []


def box_runs(name):
    """Контейнер работает. Docker, который не отвечает, — отказ: снимок папки под
    живой программой был бы ни на что не годен."""
    if not shutil.which("docker"):
        return False
    rc, said = command("docker", "inspect", "-f", "{{.State.Running}} {{.State.Paused}}", name)
    if rc != 0 and "no such" not in said.lower():
        raise Problem("docker does not answer, so the folder of %s cannot be copied: %s" % (name, said[-300:]))
    return rc == 0 and said == "true false"


# ---- снимок папки контейнера

DATABASE = re.compile(r"\.(db|sqlite3?)(-wal|-shm|-journal)?$")


def lay(top, skip, stage, was, since):
    """Проход снимка: {путь: stat}. Второй раз ложатся базы и то, что с первого
    прохода могло измениться."""
    now = {}
    for path, st in tree(top, skip):
        old = was.get(path)
        same = old and (old.st_ino, old.st_size, old.st_mtime_ns, old.st_ctime_ns) == (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if stat.S_ISREG(st.st_mode) and not (same and st.st_mtime_ns < since and not DATABASE.search(path)):
            os.makedirs(os.path.dirname(stage + path), exist_ok=True)
            try:
                shutil.copyfile(path, stage + path)
            except FileNotFoundError:
                continue
        now[path] = st
    for path in was.keys() - now.keys():
        with contextlib.suppress(OSError):
            os.remove(stage + path)
    return now


def sound(path):
    """Базу SQLite проверяет она сама; дописанное в журнал ложится на место.
    Ответ — что не так."""
    import sqlite3
    try:
        with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            said = [r[0] for r in c.execute("PRAGMA integrity_check(3)")]
    except sqlite3.Error as e:
        said = [str(e)]
    return "" if said == ["ok"] else "; ".join(said)


def is_database(path):
    with open(path, "rb") as f:
        return f.read(16) == b"SQLite format 3\0"


def snapshot(row, stage, stood):
    """Папка контейнера, как она была в один миг: {путь: stat}, содержимое — в stage."""
    top = under(row)[0]
    skip = under(row, row.skip + row.later) if row.skip + row.later else []
    need = sum(st.st_size for _, st in tree(top, skip) if stat.S_ISREG(st.st_mode))
    if free(OWN) < need + SPARE:
        raise Problem("no room for the snapshot of %s: it takes %s, and %s is free on the disk of %s" % (top, amount(need), amount(free(OWN)), VAR))
    began = time.time_ns()
    files = lay(top, skip, stage, {}, 0)
    if box_runs(row.who):
        try:
            hold("box", [row.who])
            files = lay(top, skip, stage, files, began - 2 * 10**9)
        finally:
            left = release(stood)
        if left:
            raise Problem("; ".join(left))
    for path in sorted(p for p, st in files.items() if stat.S_ISREG(st.st_mode)):
        if path in files and is_database(stage + path):
            why = sound(stage + path)
            if why:
                raise Problem("the database %s is damaged: %s" % (path, why))
            for tail in ("-wal", "-shm", "-journal"):
                files.pop(path + tail, None)
    return files


# ---- что в копии, кроме файлов

def text_of(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def our_units():
    """Службы наших программ: {имя: {"by": installer или hand, "off": выключена, …}}."""
    out = {}
    for path in sorted(glob.glob(UNITS + "/*.service")):
        name, text = os.path.basename(path), text_of(path)
        run = re.search(r"^ExecStart\s*=\s*[-@:+!|]*\"?([^\s\"]+)", text, re.M)
        ours = "deploy/linux/install-" in text
        if name != "esbackup.service" and (ours or run and os.path.basename(run[1]) in PROGRAMS):
            out[name] = {"by": "installer" if ours else "hand",
                         "off": command("systemctl", "is-enabled", name)[1] == "disabled" and command("systemctl", "is-active", name)[1] in ("inactive", "failed"),
                         "users": sorted(set(re.findall(r"^User\s*=\s*(\S+)", text, re.M)))}
    return out


def accounts(names):
    """Учётные записи служб и группы, в которых они состоят."""
    out = {}
    for n in sorted(names):
        with contextlib.suppress(KeyError):
            out[n] = {"group": grp.getgrgid(pwd.getpwnam(n).pw_gid)[0], "groups": sorted(g.gr_name for g in grp.getgrall() if n in g.gr_mem)}
    return out


def chains():
    """Цепочки квитанций: у каждой после подъёма из копии появится метка. Папки
    вне копии на новой машине заводит человек: чьи они, записано здесь же."""
    out = []
    for kind, mask in (("esgate", "esgate/gate.json"), ("esapprove", "esapprove/approve.json"), ("esmcp", "esmcp/*/mcp.json"), ("esundo", "esundo/*.json")):
        for conf in sorted(glob.glob(ETC + "/" + mask)):
            v = load(conf)
            at = lambda k: os.path.normpath(os.path.join(os.path.dirname(conf), v[k]))
            if v.get("key") and v.get("receipts") and os.path.exists(at("key")):
                c = {"unit": {"esmcp": "esmcp-%s.service" % os.path.basename(os.path.dirname(conf)), "esundo": ""}.get(kind, kind + ".service"),
                     "gateway": v.get("gateway") or kind, "owner": pwd.getpwuid(os.stat(at("key")).st_uid)[0], "folders": {},
                     **{k: at(k) for k in ("key", "receipts", "head") if v.get(k)}}
                for d in {os.path.dirname(c[k]) for k in ("receipts", "head") if k in c}:
                    if not within(d, ETC, VAR) and os.path.isdir(d):
                        st = os.stat(d)
                        c["folders"][d] = [pwd.getpwuid(st.st_uid)[0], grp.getgrgid(st.st_gid)[0], "%04o" % stat.S_IMODE(st.st_mode)]
                out.append(c)
    return out


# Путь внутри строки: в DSN (sslrootcert=/…), в команде службы. Путь адреса
# http://… — не он.
PATH = re.compile(r"(?:^|(?<=[\s=,;'\"]))/[^\s=,;'\"]+")
FOLDER_OF = {"StateDirectory": "/var/lib/", "ConfigurationDirectory": "/etc/", "LogsDirectory": "/var/log/"}


def there(path):
    return os.path.exists(path) or bool(glob.glob(path))


def named_outside(units):
    """Что называют настройки и службы, а копия не берёт: {путь: кто назвал}.
    Служба, поставленная руками, держит своё в других папках, — названо и оно, и то,
    что стоит в её настройках."""
    out = {}

    def look(v, by):
        if isinstance(v, (dict, list)):
            for x in v.values() if isinstance(v, dict) else v:
                look(x, by)
        elif isinstance(v, str):
            for p in [v] if v.startswith("/") and os.path.exists(v) else PATH.findall(v):
                p = os.path.normpath(p)
                if p not in out and p != "/" and there(p) and not within(p, ETC, VAR, "/usr", "/bin", "/dev", "/proc", "/run", "/var/run", "/sys", "/tmp", "/etc/ssl/certs"):
                    out[p] = by
                    for f in [p] if os.path.exists(p) else glob.glob(p):
                        if f.endswith(".json"):
                            look(load(f), by)

    for u in units:
        for path in [UNITS + "/" + u] + sorted(glob.glob(glob.escape(UNITS + "/" + u) + ".d/*.conf")):
            for key, v in re.findall(r"^(\w+)\s*=\s*-?(.*)$", text_of(path).replace("\\\n", " "), re.M):
                if key in FOLDER_OF:
                    v = " ".join(FOLDER_OF[key] + x.split(":")[0] for x in v.split())
                if key == "LoadCredential":
                    v = v.partition(":")[2]
                if key in FOLDER_OF or key.startswith("Exec") or key in ("EnvironmentFile", "LoadCredential", "WorkingDirectory"):
                    look(re.sub("%[a-zA-Z]", "*", v), u[:-8])
    for path, st in tree(ETC):
        if path.endswith(".json") and path not in (CONF, ETC + "/server.json"):
            look(load(path), path)
    # Чему доверяет сама машина: УЦ офиса ставят в её список.
    for path in glob.glob("/usr/local/share/ca-certificates/**/*.crt", recursive=True) + glob.glob("/etc/pki/ca-trust/source/anchors/*"):
        out[path] = "the list of certificates this machine trusts"
    # Папка службы в /etc называется целиком: в её настройках бывают и имена без
    # пути. А то, что в названной папке, отдельно не называется.
    own = re.compile(r"/etc/(?!(?:default|pki|ssl|systemd)/)[^/]+(?=/)")
    out = {own.match(p)[0] if not by.startswith("/") and own.match(p) else p: by for p, by in out.items()}
    return {p: by for p, by in sorted(out.items()) if not any(p.startswith(q + "/") for q in out)}


def versions():
    out = {}
    for n in PROGRAMS:
        if os.path.exists(BIN + "/" + n):
            rc, said = command(BIN + "/" + n, "-version")
            out[n] = said.splitlines()[0][len(n) + 1:] if rc == 0 and said.startswith(n + " ") else "not known"
    return out


def store_replica():
    return (load(ETC + "/store/evidencestore.json").get("replica") or {}).get("url") or ""


# ---- копия

def host_name():
    return re.sub(r"[^A-Za-z0-9.-]", "-", socket.gethostname()) or "server"


def meta(tar, name, value):
    data = json.dumps(value, ensure_ascii=False, indent=1).encode()
    m = tarfile.TarInfo(name)
    m.size, m.mode, m.mtime = len(data), 0o600, int(time.time())
    tar.addfile(m, io.BytesIO(data))
    return json.loads(data)


def take(conf, stage, trouble):
    """Снимает копию, читает её обратно и даёт ей имя. trouble — что неладно на
    сервере после неё, хотя сама она цела."""
    usable(conf)
    password = password_of(conf["password_file"]) if conf.get("password_file") else b""
    began, folder = time.time(), conf["folder"]
    ours = "evidencestore-" + host_name()
    # Со временем в имени: машина gate не трогает копий соседки gate-2.
    mine = re.compile(re.escape(ours) + r"-\d{8}-\d{6}Z\.tar\.gz(\.gpg)?")
    for f in os.listdir(folder):
        if f[0] == "." and f.endswith(".part") and mine.fullmatch(f[1:-5]):
            os.remove(folder + "/" + f)  # от копии, убитой на середине
    name = ours + time.strftime("-%Y%m%d-%H%M%SZ.tar.gz", time.gmtime(began)) + (".gpg" if password else "")
    part = "%s/.%s.part" % (folder, name)
    stood, left_out, replica = {}, [], store_replica()
    aside = [p for r in FOLDERS for p in under(r)]
    skip = {p: r.why for r in FOLDERS for p in (under(r) if r.how == "empty" else under(r, r.skip) if r.skip else ())}
    if replica:
        skip.update((under(r)[0] + "/data", "the evidence store has a copy of its own: " + replica) for r in FOLDERS if r.path == "store")
    size = sum(st.st_size for top in (ETC, VAR) for _, st in tree(top, skip) if stat.S_ISREG(st.st_mode))
    try:
        with contextlib.ExitStack() as scope:
            out = Out(part, password, scope)
            with tarfile.open(fileobj=out, mode="w|", bufsize=CHUNK, format=tarfile.PAX_FORMAT) as tar:
                tar.copybufsize = CHUNK
                programs = versions()
                header = {"format": FORMAT, "taken": iso(began), "host": host_name(), "version": programs.get("esreceipt", ""), "bytes": size}
                meta(tar, "HEADER.json", header)
                t = Taking(tar)
                # Сборщики стоят первыми: всё, что они уже прочли, есть в файлах
                # квитанций, открытых после.
                logs = Logs(scope)
                try:
                    for r in rows("stop"):
                        hold("unit", running(r.who))
                        logs.hold()
                        t.folder(under(r)[0], skip)
                        if replica and r.path == "store":
                            for n in ("keyring.dat", "copy.key", "chain/sign.key", "tsa-local"):
                                t.folder("%s/data/%s" % (under(r)[0], n))
                finally:
                    trouble += release(stood)
                logs.into(t)
                for path, st in tree(VAR, aside):
                    if not logs.mine(path, st):
                        t.one(path, st, cut=True)
                t.folder(ETC)
                # Журналы прочитаны: что в них напишут позже, того в копии нет.
                ended = iso(time.time())
                units = our_units()
                for u in units:
                    t.folder(UNITS + "/" + u)
                for u in [*units, "esbackup.service", "esbackup.timer"]:
                    t.folder(UNITS + "/" + u + ".d")
                for r in rows("pause"):
                    for path, st in sorted(snapshot(r, stage, stood).items()):
                        if stat.S_ISREG(st.st_mode):
                            with open(stage + path, "rb") as f:
                                t.add(path, st, "file", f, os.fstat(f.fileno()).st_size)
                        else:
                            t.one(path, st)
                    for path in under(r, r.later) if r.later else ():
                        t.folder(path)
                for r in rows("empty"):
                    t.add(under(r)[0], os.stat(under(r)[0]), "dir")
                users = {f["user"] for f in t.files if f["user"]} | {n for u in units.values() for n in u["users"]}
                manifest = dict(header, ended=ended, programs=programs, chat_image=load(ETC + "/chat/chat.json").get("image", ""), units=units,
                                accounts=accounts(users), chains=chains(), replica=replica, outside=named_outside(units),
                                left_out={p: why for p, why in skip.items() if os.path.exists(p)}, files=t.files)
                manifest = meta(tar, "MANIFEST.json", manifest)
            out.finish()
        if scan(part, password)[1] != manifest:
            raise Problem("the copy was read back and is not what was written: is the disk of %s failing?" % folder)
        os.rename(part, "%s/%s" % (folder, name))
        fd = os.open(folder, os.O_RDONLY)
        os.fsync(fd)
        os.close(fd)
    except OSError as e:
        if e.errno in (errno.ENOSPC, errno.EDQUOT):
            last = (load(LAST).get("last") or {}).get("size")
            raise Problem("no space left for the copy: %s is free in %s, %s on the disk of %s%s" % (
                amount(free(folder)), folder, amount(free(VAR)), VAR, ", and the last copy took " + amount(last) if last else ""))
        raise
    finally:
        with contextlib.suppress(OSError):
            os.remove(part)
    for u in stood:  # не упал ли тот, кого только что подняли
        if any(fnmatch.fnmatch(u, r.who) for r in rows("stop")) and not running(u):
            trouble.append("%s does not run after the copy: journalctl -u %s" % (u, u))
    done = {"file": folder + "/" + name, "taken": iso(began), "size": os.path.getsize(folder + "/" + name), "sha256": digest(folder + "/" + name),
            "files": len(t.files), "seconds": round(time.time() - began, 1), "stood": stood, "encrypted": bool(password), "outside": manifest["outside"], "replica": replica}
    if os.stat(done["file"]).st_mode & 0o077 and not password:
        done["open"] = True
    # Часы раньше спешили — и у старых копий дата из будущего: снятая только что всё
    # равно самая новая.
    old = sorted(filter(mine.fullmatch, os.listdir(folder)), key=lambda f: (f <= name, f))[:-conf["keep"]]
    for f in old:
        os.remove(folder + "/" + f)
    done["deleted"] = len(old)
    return done


WORDS = {
    "en": ("The copy of the server %s was not made: %s", "The last good one is of %s.", "There is not one yet.", "On the server: sudo esbackup status"),
    "ru": ("Копия сервера %s не снята: %s", "Последняя целая — от %s.", "Целой ещё не было ни одной.", "На сервере: sudo esbackup status"),
}


def tell(why, last):
    """Тревога тем же людям, которых зовёт шлюз (notify в его настройках): ночью
    журнал не читает никто."""
    notify = load(ETC + "/esgate/gate.json").get("notify") or {}
    words = WORDS.get(notify.get("language"), WORDS["en"])
    text = "\n".join([words[0] % (host_name(), why), words[1] % shown(last["taken"]) if last else words[2], words[3]])
    env = dict(x.split("=", 1) for x in shlex.split(command("systemctl", "show", "-p", "Environment", "--value", "esgate")[1]) if "=" in x)
    proxies = {k: env.get(k + "_proxy") or env.get(k.upper() + "_PROXY") for k in ("http", "https")}
    for to in notify.get("to") or []:
        kind, url = to.get("type"), to.get("url") or ""
        if kind == "telegram":
            chat = to.get("chat") or ""
            url = "%s/bot%s/sendMessage" % ((url or "https://api.telegram.org").rstrip("/"), to.get("token"))
            body = {"chat_id": int(chat) if re.fullmatch(r"-?\d+", chat) else chat, "text": text}
        elif kind == "slack":
            body = {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
        else:
            body = {"text": text, "title": "", "events": [{"time": iso(time.time()), "signals": [{"kind": "copy-failed", "detail": text}]}]}
        try:
            request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({k: v for k, v in proxies.items() if v}))
            with opener.open(request, timeout=20):
                say("   told: " + (to.get("name") or kind))
        except (OSError, ValueError) as e:  # адрес — с ключом: в журнал идёт только причина
            say("   not told, %s: %s" % (to.get("name") or kind, getattr(e, "code", None) or getattr(e, "reason", None) or type(e).__name__))


@contextlib.contextmanager
def alone():
    """Одна копия (или один подъём) за раз."""
    with open(LOCK, "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            stop("another copy is being made now")
        yield


def run():
    """Копия под службой esbackup: по таймеру или systemctl start."""
    conf, was, began = load(CONF), load(LAST), time.time()
    if not conf:
        stop("no copies are set up: sudo ./install.sh --backup FOLDER")
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
    os.umask(0o077)
    with alone():
        release()  # прошлая копия убита вместе с resume
        os.makedirs(OWN, 0o700, exist_ok=True)
        stage, trouble, last = OWN + "/stage", [], was.get("last")
        state = lambda: {"tried": iso(began), **({"last": last} if last else {})}
        shutil.rmtree(stage, ignore_errors=True)
        try:
            signal.signal(signal.SIGTERM, stopped)
            try:
                save(LAST, dict(state(), running=True))
            except OSError as e:
                raise Problem("nothing can be written to %s: %s" % (OWN, e.strerror))
            say("a copy of this server to " + conf["folder"])
            last = take(conf, stage, trouble)
            why = "; ".join(trouble)
        except (Problem, OSError, tarfile.TarError) as e:
            why = "; ".join([str(e) or type(e).__name__] + trouble)
        except Exception as e:  # ошибка здесь же, в программе: ночью и о ней скажут
            traceback.print_exc()
            why = "; ".join(["%s: %s" % (type(e).__name__, e)] + trouble)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        shutil.rmtree(stage, ignore_errors=True)
        with contextlib.suppress(OSError):  # диск сервера полон: людям скажут всё равно
            save(LAST, dict(state(), why=why))
    if last and last.get("taken") == iso(began):
        for line in about(last):
            say(line)
    if why:
        say("error: " + why)
        tell(why, last)
        sys.exit(1)


def stopped(*_):
    raise Problem("it was stopped before it was done: by hand, or this machine went down or ran out of memory, or six hours had passed")


def resume():
    """ExecStopPost: копии больше нет, чем бы она ни кончилась. Кого она остановила —
    работают; о той, которую убили, записано, и люди знают."""
    for text in release():
        say("error: " + text)
    if os.environ.get("EXIT_CODE", "exited") == "exited":
        return  # вышла сама — и всё, что надо, сказала (run), хотя бы её и остановили
    now, why = load(LAST), "it was killed before it was done" + (": this machine ran out of memory" if os.environ.get("SERVICE_RESULT") == "oom-kill" else "")
    now["tried"] = now["tried"] if now.pop("running", None) else iso(time.time())
    say("error: " + why)
    with contextlib.suppress(OSError):
        save(LAST, dict(now, why=why))
    tell(why, now.get("last"))


def about(last):
    """О снятой копии: строка о ней самой и то, что о ней надо знать."""
    stood = last.get("stood") or {}
    rest = ["%s for %.1f s" % (n, s) for n, s in sorted(stood.items(), key=lambda x: -x[1])]
    out = ["   %s: %s, %d files, read back and whole, in %.0f s%s" % (last["file"], amount(last["size"]), last["files"], last["seconds"],
                                                                     "; stood still: " + ", ".join(rest) if rest else "")]
    if last.get("open"):
        out.append("WARNING: %s keeps no permissions of files: whoever reads that folder reads the copy. --password-file FILE encrypts it" % os.path.dirname(last["file"]))
    if last.get("replica"):
        out.append("NOTE: the records of the evidence store are not in it: the store has a copy of its own, " + last["replica"])
    if last.get("outside"):
        out += ["NOTE: not in it, because it is outside %s and %s:" % (ETC, VAR)] + ["      %s, named by %s" % x for x in last["outside"].items()]
    return out


def status():
    """Строки для install.sh --status; код 1 — копий нет или последняя не годится."""
    conf, now = load(CONF), load(LAST)
    last, bad, lines, away = now.get("last"), [], [], ""
    try:
        usable(conf)
    except Problem as e:
        away = str(e)
        bad.append(away)
    if command("systemctl", "is-active", "esbackup.timer")[1] != "active":
        bad.append("the timer is off, and no copy is made at night: systemctl enable --now esbackup.timer")
    if now.get("running") and command("systemctl", "is-active", "esbackup.service")[1] != "activating":
        now["why"] = "this machine went off before it was done"
    if now.get("why") and now["why"] != away:
        bad.append("the last try, %s: %s" % (shown(now["tried"]), now["why"]))
    if not last:
        lines.append("none yet; the first one at %s, or now: sudo esbackup now" % conf.get("at"))
    else:
        age = time.time() - when(last["taken"])
        head = "the last one of %s, %s" % (shown(last["taken"]), amount(last["size"]))
        if not os.path.exists(last["file"]):
            bad += [] if away else ["%s is not there" % last["file"]]
        elif os.path.getsize(last["file"]) != last["size"] or digest(last["file"]) != last["sha256"]:
            bad.append("%s was damaged after it was made: make another one, sudo esbackup now" % last["file"])
        else:
            head += ", whole: " + last["file"]
        if age > OLD:
            bad.append("it is %d days old" % (age // 86400))
        lines.append(head)
        if last.get("open"):
            lines.append("NOTE: its folder keeps no permissions, and whoever reads the folder reads the copy: --password-file")
        if last.get("outside"):
            names = list(last["outside"])
            lines.append("NOTE: not in it, and the settings name them: %s%s" % (", ".join(names[:5]), " and %d more (journalctl -u esbackup)" % (len(names) - 5) if len(names) > 5 else ""))
    if now.get("running") and not now.get("why"):
        lines.append("one more is being made now")
    if not conf.get("own_disk"):
        lines.append("NOTE: they are on the server's own disk and are lost with it: name a folder on another one")
    if os.path.exists(LEFT):
        lines.append("NOTE: this server was restored from a copy, and what was left to do then is in %s. Delete that file when all of it is done" % LEFT)
    for i, text in enumerate(lines + bad):
        say("%-12s %s" % ("" if i else "copies", text))
    return 1 if bad else 0


# ---- сервер из копии

OURS = re.compile(r"(es[a-z]+(-[a-z0-9_-]+)?|evidencestore)$")  # учётные записи служб и их общая группа


def as_user(user, *cmd):
    if user == "root":
        return list(cmd)
    return ["runuser", "-u", user, "--"] + list(cmd) if shutil.which("runuser") else ["setpriv", "--reuid", user, "--regid", user, "--init-groups"] + list(cmd)


def release_of(text):
    m = re.search(r"\bv(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(map(int, m.groups())) if m else None


def program(bin_dir, name):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, os.uname().machine)
    for path in (bin_dir + "/" + name, "%s/%s-linux-%s" % (bin_dir, name, arch)):
        if os.path.isfile(path):
            return path
    raise Problem("no %s in %s: unpack the whole archive of the release and run install.sh there" % (name, bin_dir))


def addresses():
    """Адреса этой машины."""
    rc, said = command("ip", "-o", "addr", "show")
    return set(re.findall(r"inet6? ([0-9a-f.:]+)", said)) if rc == 0 else set()


def lead_to(name):
    try:
        return {a[4][0].split("%")[0] for a in socket.getaddrinfo(name.strip("[]"), None)}
    except OSError:
        return set()


def still_there(names, port, pem):
    """Адрес, по которому и сейчас отвечает сервер с этим сертификатом: прежний
    не выключен."""
    try:
        ours = ssl.PEM_cert_to_DER_cert(re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)[0] + "\n")
    except (TypeError, ValueError):
        return ""
    for address in sorted({a for n in names for a in lead_to(n)}):
        try:
            ctx = ssl._create_unverified_context()
            with socket.create_connection((address, port), 3) as s, ctx.wrap_socket(s) as t:
                if t.getpeercert(True) == ours:
                    return "%s:%d" % (address, port)
        except (OSError, ValueError):
            continue
    return ""


def port_of(conf, default):
    m = re.search(r":(\d+)$", str(conf.get("listen") or ""))
    return int(m[1]) if m else default


def fixed(top):
    """Папку не заменить другой: на ней диск, или это ссылка. Копия ложится внутрь."""
    return os.path.islink(top) or os.path.isdir(top) and mount_of(top) == top


class Laying:
    """Копия ложится рядом с местом, которое займёт: до сверки никто её не видит,
    а потом папка встаёт на место одним переименованием."""

    def __init__(self):
        self.tops = {ETC: "/etc/.evidencestore-restore", UNITS: "/etc/.evidencestore-restore-units", VAR: "/var/lib/.evidencestore-restore"}
        for top in filter(fixed, (ETC, VAR)):
            self.tops[top] = top + "/.evidencestore-restore"
        self.links = []

    def clean(self):
        for d in self.tops.values():
            shutil.rmtree(d, ignore_errors=True)

    def place(self, top, undo):
        """Папка top встаёт на место; как убрать её обратно — в undo."""
        src = self.tops[top]
        if not src.startswith(top + "/"):
            if os.path.isdir(top):
                os.rmdir(top)
            os.rename(src, top)
            undo.append(lambda: shutil.rmtree(top))
            return
        for name in os.listdir(src):
            to = top + "/" + name
            os.rename(src + "/" + name, to)
            undo.append(lambda to=to: shutil.rmtree(to) if os.path.isdir(to) and not os.path.islink(to) else os.remove(to))
        st = os.stat(src)
        os.chown(top, st.st_uid, st.st_gid)
        os.chmod(top, stat.S_IMODE(st.st_mode))

    def begin(self, header):
        if time.time() < when(header["taken"]):
            raise Problem("the clock of this machine says %s, and the copy is of %s: set the clock first" % (shown(iso(time.time())), shown(header["taken"])))
        need, where = int(header.get("bytes") or 0), os.path.dirname(self.tops[VAR])
        room = free(where)
        if room < need * 1.05 + SPARE / 4:
            raise Problem("not enough room in %s: the copy holds %s, and %s is free" % (where, amount(need), amount(room)))
        self.clean()
        for d in self.tops.values():
            os.mkdir(d, 0o700)

    def at(self, name):
        for top, d in self.tops.items():
            if within("/" + name, top):
                return d + ("/" + name)[len(top):]
        raise Problem("a name out of place in the copy: " + name)

    def put(self, name, kind, target):
        to = self.at(name)
        if kind == "link":
            self.links.append((to, target))
            return None
        if kind == "dir":
            os.makedirs(to, 0o700, exist_ok=True)
            return None
        os.makedirs(os.path.dirname(to), 0o700, exist_ok=True)
        return open(to, "xb")

    def check(self, manifest):
        """Настройки читаются, базы целы: спросить, пока ничего не тронуто."""
        for f in manifest["files"]:
            path, to = "/" + f["path"], self.at(f["path"])
            if f["type"] != "file":
                continue
            if must_parse(path):
                try:
                    with open(to, encoding="utf-8-sig") as g:
                        json.load(g)
                except ValueError as e:
                    raise Problem("%s in the copy is not valid JSON: %s" % (path, e))
            if any(within(path, *under(r)) for r in FOLDERS if r.how == "pause") and is_database(to):
                why = sound(to)
                if why:
                    raise Problem("the database %s in the copy is damaged: %s" % (path, why))

    def own(self, manifest):
        """Владельцы — по именам: номера на новой машине другие. Время файлов —
        прежнее. Сперва содержимое, папки — после него."""
        for to, target in self.links:
            os.symlink(target, to)
        ids, foreign = {}, set()

        def number(kind, get, name, n):
            if (kind, name, n) not in ids:
                try:
                    ids[kind, name, n] = n if name is None else get(name)[2]
                except KeyError:
                    foreign.add(name)
                    ids[kind, name, n] = 0
            return ids[kind, name, n]

        for f in sorted(manifest["files"], key=lambda f: f["path"], reverse=True):
            to = self.at(f["path"])
            os.chown(to, number("user", pwd.getpwnam, f["user"], f["uid"]), number("group", grp.getgrnam, f["group"], f["gid"]), follow_symlinks=False)
            if f["type"] != "link":
                os.chmod(to, f["mode"])
                os.utime(to, ns=(f["mtime"], f["mtime"]))
        return foreign


def in_the_way():
    """Что от evidencestore уже есть на машине; пусто — она чистая."""
    here = [UNITS + "/" + u for u in our_units()]
    return here + [d for d in (ETC, VAR) if os.path.isdir(d) and set(os.listdir(d)) - {"lost+found"}]


def make_accounts(manifest):
    names = {n: a for n, a in manifest["accounts"].items() if OURS.match(n)}
    groups = {f["group"] for f in manifest["files"] if f["group"] and OURS.match(f["group"])} | {g for a in names.values() for g in [a["group"]] + a["groups"] if OURS.match(g)}
    have = lambda kind, n: command("getent", kind, n)[0] == 0
    for g in sorted(groups - {a["group"] for a in names.values()}):
        if not have("group", g):
            must("groupadd", "--system", g)
    for n, a in names.items():
        if not have("passwd", n):
            own = ["--gid", a["group"]] if have("group", a["group"]) else ["--user-group"]
            must("useradd", "--system", *own, "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", n)
    for n, a in names.items():
        more = [g for g in a["groups"] if OURS.match(g)]
        if more:
            must("usermod", "-a", "-G", ",".join(more), n)


def must(*cmd, timeout=600):
    rc, said = command(*cmd, timeout=timeout)
    if rc != 0:
        raise Problem("%s: %s" % (shlex.join(cmd), said[-1500:]))
    return said


def chain_marks(manifest):
    """Метка в каждой цепочке квитанций — от имени службы, чей это ключ. Без метки
    цепочка повторила бы номера прежнего сервера, поэтому служба, у которой её
    поставить не вышло, не ставится. Ответ — {служба: (почему, команды человеку)}."""
    left = {}
    for c in manifest["chains"]:
        mark = ["esreceipt", "restored", "-key", c["key"], "-gateway", c["gateway"], "-file", c["receipts"], "-copied", manifest["taken"], *(["-head", c["head"]] if c.get("head") else [])]
        if not os.path.exists(c["key"]):
            why = "its key, %s, was outside the folders of the copy and is not here" % c["key"]
        else:
            rc, said = command(*as_user(pwd.getpwuid(os.stat(c["key"]).st_uid)[0], BIN + "/" + mark[0], *mark[1:]))
            if rc == 0:
                continue
            why = " ".join(said[-500:].split()).removeprefix("error: ")
        folders = ["sudo install -d -o %s -g %s -m %s %s   # when the disk it was on is lost" % (*who, shlex.quote(d)) for d, who in c["folders"].items() if not os.path.isdir(d)]
        left[c["unit"] or c["gateway"]] = why, folders + ["sudo -u %s %s" % (c["owner"], shlex.join(mark))]
    return left


def collectors(manifest, with_store):
    """Сборщики идут дальше с места копии. Ответ — [(источник, эпоха)], которые
    должно принять хранилище на другой машине, и что сказать человеку об источниках,
    которые идти дальше не могут: они стоят, а остальные работают (cmd/escollect, goOn)."""
    binds, todo = [], []
    for conf in sorted(glob.glob(ETC + "/escollect/receipts.json") + glob.glob(ETC + "/escollect/db-*.json")):
        name = os.path.basename(conf)[:-5]
        # Времена файлов в копии — до той минуты, когда их дочитали.
        cmd = ["escollect", "-config", conf, "-restored", "-copied", manifest["ended"], *(["-with-store"] if with_store else [])]
        rc, said = command(*as_user("escollect", BIN + "/" + cmd[0], *cmd[1:]), timeout=600)
        binds += re.findall(r"sources bind -source (\S+) -epoch (\S+)", said)
        stuck = re.findall(r"^(\S+): cannot go on: (.*)$", said, re.M)
        if rc != 0 and not stuck:
            stuck = [("every source of " + conf, " ".join(said[-500:].split()))]
        if stuck:
            unit = "escollect" if name == "receipts" else "escollect-" + name
            todo.append("The collector stands still with what is named here, and sends the rest:\n" + "".join("  %s: %s\n" % x for x in stuck) +
                        "To run it again (with -logs-lost at the end when there will never be that log, or its system was removed before the copy):\n"
                        "  sudo systemctl stop %s\n  sudo -u escollect %s\n  sudo systemctl start %s" % (unit, shlex.join(cmd), unit))
    return binds, todo


def keys_from_backup(conf):
    """Резерв ключей хранилища на другом диске новее копии: keyring.dat — оттуда,
    иначе хранилище не положит в резерв старый файл поверх нового."""
    folder, main = (conf.get("keys") or {}).get("backup_dir") or "", os.path.join(conf.get("data_dir") or "", "keyring.dat")
    spare = folder + "/keyring.dat"
    if not within(folder, VAR) and os.path.isfile(spare) and os.path.isfile(main) and os.stat(spare).st_mtime > os.stat(main).st_mtime + 2:
        st = os.stat(main)
        shutil.copyfile(spare, main)
        os.chown(main, st.st_uid, st.st_gid)
        return spare
    return ""


def install_steps(units):
    """Установщики выпуска — в том же порядке, что при обновлении, и службы, которые
    каждый поднимает; первая — та, ради которой он. Чат — после всех: его образ
    качается минутами."""
    has = lambda *names: [n + ".service" for n in names if n + ".service" in units]
    steps = [("the gateway and the manager's page", ["install-server.sh"], has("esgate", "esview"))]
    steps += [(u[6:-8], ["install-mcp.sh", "--name", u[6:-8]], [u] + has("esapprove")) for u in sorted(units) if u.startswith("esmcp-") and units[u]["by"] == "installer"]
    steps.append(("the evidence store and the collectors" if has("esstore") else "the collectors", ["install-store.sh"],
                  has("esstore", "escollect") + [u for u in sorted(units) if u.startswith("escollect-db-")]))
    steps.append(("the chat (its image is downloaded, which can take some minutes)", ["install-chat.sh"], has("eschat")))
    steps.append(("the graphs (their images are downloaded, which can take some minutes)", ["install-monitoring.sh"], has("esgrafana", "esmetrics")))
    return [x for x in steps if x[2] and units[x[2][0]]["by"] == "installer"]


# Что при подъёме из копии предупреждением не является: об имени сервера сказано в
# конце, а повёрнутые файлы квитанций лежали и на прежнем сервере.
EXPECTED = re.compile(r"the employees' files name the gateway by the first --name|collector_spools names no collector")


def step(i, n, what, cmd, bin_dir):
    """Один установщик: строка на экране, а всё, что он сказал, — если не вышло."""
    print("[%d of %d] %s ... " % (i, n, what), end="", flush=True)
    path = bin_dir + "/" + cmd[0]
    if not os.path.exists(path):
        say("not here")
        return "no %s in %s: take the archive of a release that has it" % (cmd[0], bin_dir)
    rc, said = command(path, *cmd[1:], *([] if cmd[0] == "install-chat.sh" else ["--bin", bin_dir]), timeout=3600)
    say("done" if rc == 0 else "did not finish")
    for line in said.splitlines():
        if rc != 0 or re.search(r"WARNING:|level=(WARN|ERROR)", line) and not EXPECTED.search(line):
            say("    " + line)
    return "" if rc == 0 else "%s did not finish: %s\nCorrect it, then: sudo ./%s" % (what.split(" (")[0], (said.splitlines() or ["no reason given"])[-1][-500:], shlex.join(cmd))


LOCAL = ("127.0.0.1", "localhost", "::1", "")


def left_for_people(manifest, binds, failed):
    """Что остаётся человеку: этого машина за него не сделает."""
    todo = ["Keep the old server off. Two servers with the same keys write two histories, and the evidence store takes only one."]
    names = load(ETC + "/server.json").get("names") or []
    mine = addresses()
    lost = [(n, sorted(lead_to(n))) for n in names if not re.fullmatch(r"localhost|127\..*|\[?::1\]?", n) and not lead_to(n) & mine]
    here = ", ".join(sorted(a for a in mine if ":" not in a and not re.match(r"127\.|172\.17\.", a)))
    for n, at in lost:
        if at == [n.strip("[]")]:
            todo.append("The machines of the office call the server by the address %s, and this machine has %s: give it that address. Nothing changes on their machines then." % (n, here))
        else:
            todo.append("The name %s leads to %s, and this machine is %s: change the record in the DNS. Nothing changes on the machines of the office then." % (n, ", ".join(at) or "nowhere", here))
    todo += failed
    if binds:
        todo.append(("When the store is back, it" if manifest["replica"] else "The evidence store is on another machine and") +
                    " has to accept this server once. The collectors wait for it and go on by themselves." + ("" if manifest["replica"] else " There:") + "\n" + "\n".join(
            "  sudo -u esstore evidencestore sources bind -config %s/store/evidencestore.json -source %s -epoch %s" % (ETC, s, e) for s, e in binds))
    for conf in sorted(glob.glob(ETC + "/esmcp/*/mcp.json")):
        m = re.search(r"(?:^|\s)host\s*=\s*'?([^\s']*)", load(conf).get("dsn") or "")
        if load(conf).get("dsn") and (not m or m[1] in LOCAL or m[1].startswith("/")):
            todo.append("The database behind %s was on the old server and is not in this copy: bring it back from its own, with its roles." % os.path.basename(os.path.dirname(conf)))
    if glob.glob(ETC + "/esmcp/*/mcp.json"):
        todo.append("What agents changed after the copy was made is in their databases and systems, and this server does not know it: requests that waited for approval are forgotten, the limits of the last hour do not count it. Before approving a request made anew, look whether the change is there already.")
    chat = load(ETC + "/chat/chat.json")
    if chat.get("sso") == "oidc":
        todo.append("People sign in to the chat with the company's account, at %s. If its certificate comes from an authority of the company's own, put that authority into the store of this machine, as it was on the old one, then: sudo systemctl restart eschat" % chat.get("sso_url", "").split("/.well-known/")[0])
    if load(ETC + "/server.json").get("letsencrypt"):
        todo.append("The certificate came from certbot, and certbot's own folder is not in the copy: set certbot up here before the certificate ends (docs/llm-gateway.md, A certificate from Let's Encrypt).")
    keys = load(ETC + "/store/evidencestore.json").get("keys") or {}
    for k in ("backup_dir", "roots_mirror_dir"):
        if keys.get(k) and not os.path.isdir(keys[k]):
            todo.append("The store keeps a second copy of its keys in %s, and there is no such folder here: connect that disk, or name another folder in keys.%s of %s/store/evidencestore.json, then: sudo systemctl restart esstore" % (keys[k], k, ETC))
    away = {p: by for p, by in manifest["outside"].items() if not there(p) and not any(p in x for x in failed)}
    for u in sorted(u[:-8] for u, v in manifest["units"].items() if v["by"] == "hand"):
        its = [p for p, by in away.items() if by == u]
        todo.append("The service %s was set up by hand. Its file is in %s, not started: put its program in place%s, look at it and start it." % (
            u, UNITS, ", bring back what it works with and the copy does not have (%s)" % ", ".join(its) if its else ""))
        away = {p: by for p, by in away.items() if p not in its}
    todo += ["%s, named by %s, was outside the folders of the copy and is not here: bring it back." % x for x in away.items()]
    if not os.path.exists(UNITS + "/esbackup.timer") and not any("--backup" in x for x in todo):
        todo.append("No copies are made of this server yet: sudo ./install.sh --backup FOLDER")
    return todo


def write_down(manifest, todo):
    """Список для человека — и в файл: экран мог пропасть вместе со связью. Паролей в
    нём нет, но он называет всё устройство сервера: читает его только root."""
    text = "\n".join("%3d. %s" % (i, x.replace("\n", "\n     ")) for i, x in enumerate(todo, 1))
    os.makedirs(OWN, 0o700, exist_ok=True)
    with open(os.open(LEFT + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write("This machine is the server %s as it was on %s.\nWhat is left for you:\n%s\n" % (manifest["host"], shown(manifest["taken"]), text))
    os.replace(LEFT + ".new", LEFT)
    return text


def replica_words(conf, keys):
    """Хранилище со своей копией поднимает evidencestore restore: в файле офиса его
    записей нет, только ключи."""
    c, data, url = ETC + "/store/evidencestore.json", conf["data_dir"], conf["replica"]["url"]
    # Ключей встроенной службы меток (tsa.url: local) в резерве ключей нет.
    stamps = "  sudo -u esstore cp -r %s/tsa-local %s/\n" % (keys, data) if os.path.isdir(keys + "/tsa-local") else ""
    spare = (conf.get("keys") or {}).get("backup_dir") or ""
    if spare and os.path.isfile(spare + "/keyring.dat"):
        keys = spare
    pub = env = first = ""
    with contextlib.suppress(OSError), open(ETC + "/store/store.pub") as f:
        pub = f.read().strip()
    if url.startswith("s3:"):
        env = " --preserve-env=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN"
        first = " First the keys of S3, the same as the service of the store has: export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=..."
    return ("The evidence store has a copy of its own, %s, newer than this one. Bring it back from there, and the collectors go on by themselves.%s\n"
            "  sudo -u esstore%s evidencestore restore -config %s -store-key %s -copy-key %s/copy.key\n"
            "  sudo -u esstore cp %s/keyring.dat %s/\n"
            "  sudo -u esstore cp %s/sign.key %s/chain/\n%s"
            "  sudo ./install-store.sh" % (url, first, env, c, pub, keys, keys, data, keys, data, stamps))


def restore(path, password, bin_dir, sure, only_look):
    path = os.path.abspath(path)
    if not only_look:
        here = in_the_way()
        if here:
            raise Problem("evidencestore is on this machine already (%s). A server is restored on a clean machine: ./install.sh --remove, then move %s and %s aside%s" % (
                ", ".join(here), ETC, VAR, "".join("; %s stays, and what is in it goes elsewhere" % d for d in (ETC, VAR) if fixed(d))))
    lay, undo = Laying(), []
    try:
        say("reading %s ..." % path)
        header, manifest = scan(path, password, lay.begin, lay.put)
        lay.check(manifest)
        taken, units = manifest["taken"], manifest["units"]
        mine = command(program(bin_dir, "esreceipt"), "-version")[1]
        say("A copy of the server %s of %s, whole: %d files, %s, evidencestore %s" % (
            manifest["host"], shown(taken), len(manifest["files"]), amount(sum(f.get("size", 0) for f in manifest["files"])), manifest["version"].split(" ")[0] or "?"))
        say("  its services: " + ", ".join(u[:-8] for u in sorted(units)))
        for p, why in manifest["left_out"].items():
            if not within(p, OWN):
                say("  not in it: %s: %s" % (p, why))
        for p, by in manifest["outside"].items():
            say("  not in it: %s, named by %s%s" % (p, by, "" if there(p) else ": it is not on this machine either"))
        old, new = release_of(manifest["version"]), release_of(mine)
        if old and new and new < old:
            raise Problem("the programs in %s are older (%s) than those of the copy (%s): take the folder of that release or of a later one" % (bin_dir, mine.split(" ")[1], manifest["version"].split(" ")[0]))
        if not (old and new):
            say("  NOTE: whether the programs in %s are as new as those of the copy cannot be told: %s and %s" % (bin_dir, mine, manifest["version"]))
        if only_look:
            return
        if ("eschat.service" in units or "esgrafana.service" in units) and command("docker", "info")[0] != 0:
            raise Problem("the chat or the graphs of this server run in Docker, and docker does not answer on this machine (Debian, Ubuntu: apt install docker.io). Install it and run this again")
        server = json.load(open(lay.at(ETC[1:] + "/server.json"), encoding="utf-8")) if os.path.exists(lay.at(ETC[1:] + "/server.json")) else {}
        with contextlib.suppress(OSError):
            gate, cert = load(lay.at(ETC[1:] + "/esgate/gate.json")), open(lay.at(ETC[1:] + "/tls/tls.crt")).read()
            at = still_there(server.get("names") or [], port_of(gate, 8443), cert)
            if at:
                raise Problem("the server of this copy still answers at %s. Switch it off for good first: two servers with the same keys write two histories, and the evidence store takes only one" % at)
        say("\nWhat happened on that server after %s is not in the copy. That server has to be off, and to stay off." % shown(taken))
        if not sure and not agreed("Make this machine the server?"):
            raise Problem("nothing is changed")

        make_accounts(manifest)
        foreign = lay.own(manifest)
        for top in (ETC, VAR):
            lay.place(top, undo)
        for name in [u for u, v in units.items() if v["by"] == "hand"] + [u + ".d" for u in [*units, "esbackup.service", "esbackup.timer"]]:
            src = lay.tops[UNITS] + "/" + name
            if os.path.exists(src) and not os.path.exists(UNITS + "/" + name):
                shutil.move(src, UNITS + "/" + name)
                undo.append(lambda p=UNITS + "/" + name: shutil.rmtree(p) if os.path.isdir(p) else os.remove(p))
        if shutil.which("restorecon"):
            command("restorecon", "-RF", ETC, VAR, UNITS)
        # evidencestore — тому, кто поднимет хранилище из его собственной копии (replica_words).
        for name in ["esreceipt"] + ["escollect"] * os.path.isdir(ETC + "/escollect") + ["evidencestore"] * bool(manifest["replica"]):
            if not os.path.exists(BIN + "/" + name):
                undo.append(lambda p=BIN + "/" + name: os.path.exists(p) and os.remove(p))
            must("install", "-m", "0755", program(bin_dir, name), BIN + "/" + name)
        store = load(ETC + "/store/evidencestore.json")
        with_store = bool(store) and not manifest["replica"]
        # Сборщики — раньше меток: им нужны файлы ровно те, что в копии.
        binds, stuck = collectors(manifest, with_store)
        unmarked = chain_marks(manifest)
        if manifest["replica"]:
            # Записей этого хранилища в копии нет, только ключи: поднимет его
            # replica_words.
            keys = VAR + "/store/keys-of-the-copy"
            os.rename(store["data_dir"], keys)
            of = os.stat(keys + "/copy.key")
            os.chown(keys, of.st_uid, of.st_gid)  # самой папки в копии нет
            if os.path.exists(keys + "/chain/sign.key"):
                os.rename(keys + "/chain/sign.key", keys + "/sign.key")
                os.rmdir(keys + "/chain")
        elif with_store and keys_from_backup(store):
            say("the store's keys: the newer ones of %s" % store["keys"]["backup_dir"])
    except BaseException:
        for back in reversed(undo):
            back()
        raise
    finally:
        lay.clean()

    # Дальше назад не вернуть: службы работают. Что не вышло, названо, и остальное
    # ставится всё равно. Оборвётся связь — доделается без неё, а список для
    # человека уже в файле. stuck в нём — после failed: его команды останавливают
    # службу, которую ставят те, что выше.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    sys.stdout = Screen()
    off, steps, failed = [u for u, v in units.items() if v["off"] and v["by"] == "installer"], [], []
    for what, cmd, its in install_steps(units):
        held = [u for u in its if u in unmarked]
        if held:
            failed += ["%s: not installed. Its receipts have to go on under new numbers first, and that did not work: %s.\nWhen the reason is gone:\n%s" % (
                what.split(" (")[0], unmarked[u][0], "\n".join("  " + x for x in unmarked[u][1] + ["sudo ./" + shlex.join(cmd)])) for u in held]
        elif its[0] in off and not set(its[1:]) - set(off) - {"esapprove.service"}:
            failed.append("%s was turned off on that server, and it is not installed here. To have it: sudo ./%s" % (what.split(" (")[0], shlex.join(cmd)))
        elif not (manifest["replica"] and cmd[0] == "install-store.sh"):
            steps.append((what, cmd))
    failed += ["The receipts of %s have to go on under new numbers before it works again, and that did not work: %s. When the reason is gone:\n%s" % (
        u, why, "\n".join("  " + x for x in cmds)) for u, (why, cmds) in unmarked.items() if u not in units]
    if manifest["replica"]:
        failed.append(replica_words(store, keys))
    copies = load(CONF)
    if copies:
        try:
            usable(copies)
            steps.append(("a copy every night, to " + copies["folder"], ["install-backup.sh"]))
        except Problem as e:
            failed.append("No copies are made of this server yet: %s%s" % (e, "" if "--backup" in str(e) else " Then: sudo ./install.sh --backup " + shlex.quote(copies["folder"])))
    failed += ["Files that belonged to %s belong to root here: this machine does not have that user or group." % n for n in sorted(foreign)]
    write_down(manifest, ["When this was written, the installers were still at work. If they were cut off, run what is missing, in this order (sudo ./install.sh --status names it):\n" +
                          "\n".join("  sudo ./" + shlex.join(cmd) for _, cmd in steps)] + left_for_people(manifest, binds, failed + stuck))
    say("\nFrom here on it goes to its end by itself, even without this screen. What will be left for you is in %s\n" % LEFT)
    for i, (what, cmd) in enumerate(steps, 1):
        why = step(i, len(steps), what, cmd, bin_dir)
        if why:
            failed.append(why)
    for u in off:
        if os.path.exists(UNITS + "/" + u):
            command("systemctl", "disable", "--now", u)
            failed.append("%s was turned off on that server, and it is off here. To have it: sudo systemctl enable --now %s" % (u[:-8], u[:-8]))
    say("")
    if os.path.exists(bin_dir + "/install.sh"):
        say(command(bin_dir + "/install.sh", "--status", timeout=1800)[1])
    say("\nThis machine is the server %s as it was on %s." % (manifest["host"], shown(taken)))
    say("\nWhat is left for you (it is in %s too):\n%s" % (LEFT, write_down(manifest, left_for_people(manifest, binds, failed + stuck))))


class Screen:
    """Вывод, который не роняет программу, когда терминала больше нет."""

    def write(self, text):
        with contextlib.suppress(OSError):
            os.write(1, text.encode("utf-8", "replace"))

    def flush(self):
        pass


def agreed(question):
    try:
        return input("%s (y/N) " % question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


# ---- установка: программа, служба, таймер

SERVICE = """# Written by deploy/linux/install-backup.sh; its next run writes it anew.
[Unit]
Description=esbackup: a copy of the office server of evidencestore
Documentation=https://github.com/Nikolay1994Kaz/evidencestore
After=network-online.target remote-fs.target docker.service

[Service]
Type=oneshot
ExecStart=%(me)s run
# Whatever stopped the copy, those it had stopped work again.
ExecStopPost=%(me)s resume
TimeoutStartSec=6h
UMask=0077
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
NoNewPrivileges=yes
"""

TIMER = """# Written by deploy/linux/install-backup.sh; its next run writes it anew.
[Unit]
Description=esbackup: a copy of the office server of evidencestore every night
Documentation=https://github.com/Nikolay1994Kaz/evidencestore

[Timer]
OnCalendar=*-*-* %(at)s:00
# The machine was off at that hour: the copy is made when it is on again.
Persistent=true

[Install]
WantedBy=timers.target
"""


def put(path, text, mode):
    with open(path + ".new", "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path + ".new", mode)
    os.replace(path + ".new", path)


def keep_password(path):
    """Пароль — рядом с настройками: названный файл можно убрать, а на сервере,
    поднятом из копии, ночные копии идут дальше сами."""
    line = password_of(path)
    with open(os.open(PASSWORD + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(line + b"\n")
    os.replace(PASSWORD + ".new", PASSWORD)
    return PASSWORD


def settings(a):
    """Настройки копий: записанные прошлым запуском и названные сейчас."""
    conf = {"folder": "", "keep": 14, "at": "03:00", **load(CONF)}
    if a.folder:
        conf["folder"] = os.path.abspath(a.folder)
    if not conf["folder"]:
        raise Problem("--folder names the folder the copies go to, on another disk or another machine")
    if a.keep is not None:
        if not a.keep.isdigit() or not 0 < int(a.keep) < 1000:
            raise Problem("--keep is a number of copies, 1 to 999: %s" % a.keep)
        conf["keep"] = int(a.keep)
    if a.at is not None:
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", a.at):
            raise Problem("--at is an hour and minutes, such as 03:00: %s" % a.at)
        conf["at"] = a.at
    if within(os.path.realpath(conf["folder"]), ETC, VAR):
        raise Problem("%s is inside the folders that are copied: name one on another disk" % conf["folder"])
    if a.folder:
        if not os.path.isdir(conf["folder"]):
            raise Problem("no folder %s: connect the disk first, or make the folder on it: mkdir %s" % (conf["folder"], shlex.quote(conf["folder"])))
        # Где копиям место, говорит только человек: обновление, пока диск не
        # подключён, запомнило бы вместо него системный.
        conf["mount"], conf["own_disk"] = mount_of(conf["folder"]), not one_disk(conf["folder"], VAR)
        usable(conf)
    if a.no_password:
        conf.pop("password_file", None)
    elif a.password_file:
        conf["password_file"] = keep_password(a.password_file)
    elif conf.get("password_file"):
        password_of(conf["password_file"])
    return conf


def install(a):
    if a.remove:
        if not os.path.exists(UNITS + "/esbackup.timer"):
            say("== no copies are set up on this machine")
            return
        command("systemctl", "disable", "--now", "esbackup.timer")
        for f in (UNITS + "/esbackup.timer", UNITS + "/esbackup.service", BIN + "/esbackup"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(f)
        command("systemctl", "daemon-reload")
        say("== no more copies are made; those that are there stay in %s" % load(CONF).get("folder"))
        return
    if not os.path.exists(UNITS + "/esgate.service") and not glob.glob(UNITS + "/esmcp-*.service"):
        raise Problem("no gateway and no server before a database is on this machine. The evidence store on a machine of its own has a copy of its own: docs/copy-and-witness.md")
    conf = settings(a)
    save(CONF, conf)
    if a.no_password and os.path.exists(PASSWORD):
        os.remove(PASSWORD)  # лёг бы в следующую копию, уже открытую, и открыл прежние
        say("NOTE: the password is not on this machine any more. The copies made with it open only with it: keep it elsewhere as long as you keep them")
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        put(BIN + "/esbackup", f.read(), 0o755)
    put(UNITS + "/esbackup.service", SERVICE % {"me": BIN + "/esbackup"}, 0o644)
    put(UNITS + "/esbackup.timer", TIMER % conf, 0o644)
    must("systemctl", "daemon-reload")
    must("systemctl", "enable", "esbackup.timer")
    must("systemctl", "restart", "esbackup.timer")
    say("== a copy of this server every day at %s to %s, %d of them stay" % (conf["at"], conf["folder"], conf["keep"]))
    by_hand = [u[:-8] for u, v in our_units().items() if v["by"] == "hand"]
    if by_hand:
        say("NOTE: %s: set up by hand, and copied without being stopped. If it writes to files of its own, copy them by its own means" % ", ".join(by_hand))
    try:
        usable(conf)
    except Problem as e:
        say("WARNING: no copy can be made now: %s" % e)
    if not conf["own_disk"]:
        say("WARNING: %s is on the server's own disk: when that disk dies, the copies die with it. Name a folder on another disk or on another machine" % conf["folder"])
    if conf.get("password_file"):
        say("NOTE: the copies are encrypted, and this machine keeps the password in %s. Keep it in another place too, on paper or in a password manager: when this machine is gone, no copy opens without it" % conf["password_file"])
    else:
        say("WARNING: the copies are not encrypted: whoever reads one has the keys of this server, the passwords of its databases, the private requests and the chat. --password-file FILE encrypts them")
    if a.folder:
        say("== the first copy, now")
        if not now():
            sys.exit(1)


def now():
    command("systemctl", "reset-failed", "esbackup.service")  # systemd считает и частые запуски рукой
    rc, _ = command("systemctl", "start", "esbackup.service", timeout=7 * 3600)
    state = load(LAST)
    if rc == 0 and state.get("last") and not state.get("why"):
        for line in about(state["last"]):
            say(line)
        return True
    print("esbackup: the copy was not made: %s" % (state.get("why") or "journalctl -u esbackup"), file=sys.stderr)
    return False


def options(args, *names):
    p = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    for n in names:
        if n.startswith("--") and n.endswith("="):
            p.add_argument(n[:-1])
        else:
            p.add_argument(n, action="store_true")
    a, rest = p.parse_known_args(args)
    if rest:
        stop("unknown argument %s (see --help)" % rest[0])
    return a


def main():
    what, args = (sys.argv[1] if len(sys.argv) > 1 else "--help"), sys.argv[2:]
    if what == "install":
        a = options(args, "--folder=", "--keep=", "--at=", "--password-file=", "--no-password", "--restore=", "--plan", "--yes", "--remove", "--bin=", "-h", "--help")
        if a.help or a.h:
            return print(INSTALL_HELP, end="")
    elif what in ("-h", "--help", "help"):
        return print(HELP, end="")
    if os.geteuid() != 0:
        stop("run it as root")
    if not os.path.isdir("/run/systemd/system"):
        stop("this machine does not run systemd")
    if what == "install" and a.restore:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
        signal.signal(signal.SIGHUP, lambda *_: sys.exit("stopped"))  # до первой службы: всё возвращается как было
        with alone():
            restore(a.restore, password_for(a.restore, a.password_file), os.path.abspath(a.bin or os.path.dirname(os.path.abspath(__file__))), a.yes, a.plan)
    elif what == "install":
        if a.plan or a.yes:
            stop("--plan and --yes go with --restore")
        install(a)
    elif what == "run":
        run()
    elif what == "resume":
        resume()
    elif what == "now":
        options(args)
        if not load(CONF):
            stop("no copies are set up: sudo ./install.sh --backup FOLDER")
        sys.exit(0 if now() else 1)
    elif what == "status":
        options(args)
        sys.exit(status())
    elif what == "check":
        a = options(args[1:], "--password-file=")
        if not args or args[0].startswith("-"):
            stop("check FILE: which copy?")
        header, manifest = scan(args[0], password_for(args[0], a.password_file or load(CONF).get("password_file")))
        say("%s: whole. The server %s as it was on %s: %d files, %s" % (args[0], manifest["host"], shown(manifest["taken"]), len(manifest["files"]), manifest["version"]))
    else:
        stop("unknown command %s (see --help)" % what)


if __name__ == "__main__":
    try:
        main()
    except (Problem, OSError) as e:
        stop(str(e))
    except (KeyboardInterrupt, EOFError):
        stop("interrupted")
