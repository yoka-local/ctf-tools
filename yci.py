#!/usr/bin/env python3
"""YCI 2.1 — Yoka Crypto-Tool | CTF decoder and flag hunter | Python 3.9+"""
import argparse, base64, binascii, codecs, html, json, os, re, string, sys
import urllib.parse
from collections import deque
from datetime import datetime
from functools import wraps
from pathlib import Path

VERSION = "2.1"
MAX_INPUT_SIZE, MAX_OUTPUT_SIZE = 100_000, 100_000
MAX_DEPTH, MAX_STATES, MAX_CIPHER_SOURCES = 6, 250, 30
DISPLAY_LIMIT = 10
FLAG_PREFIXES = ("flag", "ctf", "picoCTF", "HTB", "YCI", "hackthebox",
                 "DUCTF", "corctf", "uiuctf", "amateursCTF")
FLAG_RE = re.compile(r"(?i)(?:" + "|".join(map(re.escape, FLAG_PREFIXES)) +
                     r")\{[^{}\r\n]{1,200}\}")
WORDS = set("""
a about after all also an and are as at be been before being but by can
come could day do does for from get go good had has have he her here him
his how i if in into is it its just know like little look made make many
me more most my new no not now of on one only or other our out over said
see she should so some take than that the their them then there these they
this those through time to two up use very was we well were what when where
which who will with would you your quick brown fox jumps over the lazy dog
""".split())
FREQ = dict(zip("abcdefghijklmnopqrstuvwxyz",
    [.0817,.0149,.0278,.0425,.127,.0223,.0202,.0609,.0697,.0015,.0077,
     .0403,.0241,.0675,.0751,.0193,.001,.0599,.0633,.0906,.0276,.0098,
     .0236,.0015,.0197,.0007]))
MORSE = dict(zip(
    [".-","-...","-.-.","-..",".","..-.","--.","....","..",".---","-.-",
     ".-..","--","-.","---",".--.","--.-",".-.","...","-","..-","...-",
     ".--","-..-","-.--","--..","-----",".----","..---","...--","....-",
     ".....","-....","--...","---..","----."],
    list("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")))

USE_COLOR = sys.stdout.isatty()
class C:
    RESET="\033[0m"; RED="\033[91m"; GREEN="\033[92m"; YELLOW="\033[93m"
    PURPLE="\033[95m"; CYAN="\033[96m"; BOLD="\033[1m"
def color(s, *styles):
    return ("".join(styles)+str(s)+C.RESET) if USE_COLOR else str(s)

BANNER = r"""
 __   __  _____  _____
 \ \ / / / ____||  ___|
  \ V / | |     | |
   \ /  | |     | |
    |   | |_____| |___
    |    \_____/|_____|

       YOKA CRYPTO-TOOL
  CTF Encoding & Flag Hunter
       Version 2.1
"""

def flags(text):
    return list(dict.fromkeys(m.group(0) for m in FLAG_RE.finditer(text or "")))

def valid_text(s):
    return isinstance(s, str) and 0 < len(s) <= MAX_OUTPUT_SIZE and all(
        c.isprintable() or c in "\r\n\t" for c in s)

def safe(fn):
    @wraps(fn)
    def inner(s):
        try:
            out = fn(s)
            return out if out is not None and out != s and valid_text(out) else None
        except (ValueError, UnicodeError, binascii.Error, TypeError, OverflowError):
            return None
    return inner

@safe
def b64(s):
    s = re.sub(r"\s+", "", s)
    if len(s) < 4 or len(s) % 4 == 1 or not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", s): return None
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode()
@safe
def b32(s):
    s = re.sub(r"\s+", "", s).upper()
    if len(s) < 8 or not re.fullmatch(r"[A-Z2-7]+=*", s): return None
    return base64.b32decode(s + "=" * (-len(s) % 8)).decode()
@safe
def b16(s):
    s = re.sub(r"\s+", "", s)
    if len(s) < 4 or len(s)%2 or not re.fullmatch(r"[0-9a-fA-F]+", s): return None
    return bytes.fromhex(s).decode()
@safe
def b85(s):
    if len(s) < 5: return None
    return base64.b85decode(s.encode("ascii")).decode()
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
@safe
def b58(s):
    if len(s) < 6 or any(c not in ALPHABET for c in s): return None
    n = 0
    for c in s: n = n*58 + ALPHABET.index(c)
    raw = (b"\0" * (len(s)-len(s.lstrip("1"))) +
           (n.to_bytes((n.bit_length()+7)//8, "big") if n else b""))
    return raw.decode()
@safe
def hex_decode(s):
    s = re.sub(r"[\s:]", "", s)
    if len(s)<4 or len(s)%2 or not re.fullmatch(r"[0-9a-fA-F]+",s): return None
    return bytes.fromhex(s).decode()
@safe
def binary(s):
    s = re.sub(r"[\s,]", "", s)
    if len(s)<8 or len(s)%8 or not re.fullmatch(r"[01]+",s): return None
    return bytes(int(s[i:i+8],2) for i in range(0,len(s),8)).decode()
@safe
def decimal(s):
    p = re.split(r"[\s,]+",s.strip())
    if len(p)<2 or not all(x.isdigit() and int(x)<=255 for x in p): return None
    return bytes(map(int,p)).decode()
@safe
def url_decode(s):
    out=urllib.parse.unquote(s); return out if out!=s else None
@safe
def html_decode(s):
    out=html.unescape(s); return out if out!=s else None
@safe
def morse(s):
    if not re.fullmatch(r"[.\-/ ]+",s.strip()): return None
    out=[]
    for word in re.split(r"\s*/\s*",s.strip()):
        tokens=word.split()
        if not tokens or any(t not in MORSE for t in tokens): return None
        out.append("".join(MORSE[t] for t in tokens))
    return " ".join(out)
@safe
def rot13(s): return codecs.decode(s,"rot_13")
@safe
def rot47(s):
    return "".join(chr(33+(ord(c)-33+47)%94) if 33<=ord(c)<=126 else c for c in s)
@safe
def reverse(s): return s[::-1]
@safe
def atbash(s):
    out=[]
    for c in s:
        if "a"<=c<="z": out.append(chr(122-(ord(c)-97)))
        elif "A"<=c<="Z": out.append(chr(90-(ord(c)-65)))
        else: out.append(c)
    return "".join(out)

DECODERS = {"Base64":b64,"Base32":b32,"Base16":b16,"Base85":b85,
 "Base58":b58,"Hex":hex_decode,"Binary":binary,"Decimal":decimal,
 "URL":url_decode,"HTML":html_decode,"Morse":morse,"ROT13":rot13,
 "ROT47":rot47,"Reverse":reverse,"Atbash":atbash}

def caesar(s, shift):
    """Decode Caesar by shifting letters backwards; preserve all nonletters."""
    out=[]
    for c in s:
        if "a"<=c<="z": out.append(chr((ord(c)-97-shift)%26+97))
        elif "A"<=c<="Z": out.append(chr((ord(c)-65-shift)%26+65))
        else: out.append(c)
    return "".join(out)

def score(s):
    """Heuristic English-likeness score (0-100), not a probability."""
    letters=[c.lower() for c in s if c.isascii() and c.isalpha()]
    if not letters: return 0.0
    words=re.findall(r"[a-z']+",s.lower())
    word_ratio=sum(w in WORDS for w in words)/max(1,len(words))
    freq={c:letters.count(c)/len(letters) for c in string.ascii_lowercase}
    chi=sum((freq[c]-FREQ[c])**2/FREQ[c] for c in string.ascii_lowercase)
    freq_score=max(0,1-min(chi,2)/2)
    printable=sum(c.isprintable() or c in "\r\n\t" for c in s)/len(s)
    ascii_ratio=sum(ord(c)<128 for c in s)/len(s)
    result=15*printable+10*ascii_ratio+10*min(len(letters)/len(s),1)
    result+=35*min(word_ratio*2,1)+20*freq_score
    if re.search(r"\b[a-z]{2,}\b",s,re.I): result+=10
    if flags(s): result+=25
    if s.count(" ")/len(s)>.35: result-=8
    return round(max(0,min(result,100)),2)

def pangram(s):
    return set(c.lower() for c in s if c.isascii() and c.isalpha()) >= set(string.ascii_lowercase)

def recursive_decode(original):
    results=[{"text":original,"path":["Original"],"depth":0}]
    seen={original}; queue=deque([(original,0,["Original"])])
    while queue and len(results)<MAX_STATES:
        current,depth,path=queue.popleft()
        if depth>=MAX_DEPTH: continue
        for name,fn in DECODERS.items():
            out=fn(current)
            if out and out not in seen:
                seen.add(out)
                item={"text":out,"path":path+[name],"depth":depth+1}
                results.append(item); queue.append((out,depth+1,path+[name]))
                if len(results)>=MAX_STATES: break
    for item in results:
        item["score"]=score(item["text"]); item["flags"]=flags(item["text"])
        item["type"]="decode"
    return results

def cipher_analysis(layers):
    # Analyze intermediate decoded layers, not just the original input.
    sources=sorted(layers,key=lambda x:(sum(c.isalpha() for c in x["text"]),x["score"]),reverse=True)
    candidates=[]; seen=set(); used=0
    for src in sources:
        s=src["text"]
        if len(s)<4: continue
        used+=1
        path=" -> ".join(src["path"])
        for shift in range(1,26):
            out=caesar(s,shift)
            if out!=s and out not in seen and valid_text(out):
                seen.add(out); candidates.append({"text":out,"path":path+f" -> Caesar({shift})",
                    "method":f"Caesar shift {shift}","score":score(out),"flags":flags(out),"type":"cipher"})
        out=atbash.__wrapped__(s)
        if out and out not in seen and valid_text(out):
            seen.add(out); candidates.append({"text":out,"path":path+" -> Atbash",
                "method":"Atbash","score":score(out),"flags":flags(out),"type":"cipher"})
        raw=s.encode("utf-8")
        for key in range(1,256):
            try: out=bytes(b^key for b in raw).decode("utf-8")
            except UnicodeDecodeError: continue
            if not valid_text(out) or sum(c.isprintable() for c in out)/len(out)<.92 or out in seen: continue
            seen.add(out); candidates.append({"text":out,"path":path+f" -> XOR(0x{key:02X})",
                "method":f"Single-byte XOR 0x{key:02X}","score":score(out),"flags":flags(out),"type":"cipher"})
        if used>=MAX_CIPHER_SOURCES: break
    candidates.sort(key=lambda x:(bool(x["flags"]),x["score"]),reverse=True)
    return candidates

def display(item,n):
    print(color(f"\n[{n}] {item.get('method','Decoded layer')}",C.YELLOW,C.BOLD))
    print(f"Score: {item['score']}/100")
    print(f"Path: {' -> '.join(item['path'])}")
    if pangram(item["text"]): print(color("[i] Pangram: contains all 26 English letters.",C.CYAN))
    for f in item["flags"]: print(color("[+] FLAG CANDIDATE: "+f,C.GREEN,C.BOLD))
    print(item["text"])

def analyze(data):
    data=data.strip()
    if not data: print(color("[!] Empty input.",C.RED)); return []
    if len(data)>MAX_INPUT_SIZE: print(color("[!] Input exceeds size limit.",C.RED)); return []
    print(color("="*68,C.CYAN)); print(color(" YCI ANALYSIS ENGINE",C.PURPLE,C.BOLD)); print(color("="*68,C.CYAN))
    layers=recursive_decode(data)
    ciphers=cipher_analysis(layers)
    print(color("\n[1] TOP DECODED LAYERS",C.CYAN,C.BOLD))
    for i,x in enumerate(sorted(layers,key=lambda z:(bool(z["flags"]),z["score"]),reverse=True)[:DISPLAY_LIMIT],1): display(x,i)
    print(color("\n[2] CIPHER ANALYSIS (applied to decoded layers)",C.CYAN,C.BOLD))
    for i,x in enumerate(ciphers[:DISPLAY_LIMIT],1): display(x,i)
    all_items=layers+ciphers
    found=sorted({f for x in all_items for f in x["flags"]})
    plain=[]; known=set()
    for x in sorted(all_items,key=lambda z:z["score"],reverse=True):
        if x["text"]!=data and x["score"]>=58 and not x["flags"] and x["text"] not in known:
            known.add(x["text"]); plain.append(x)
        if len(plain)>=5: break
    print(color("\n[3] FINAL REPORT",C.PURPLE,C.BOLD))
    if found:
        print(color("[+] Flag-shaped candidates (verify with challenge):",C.GREEN,C.BOLD))
        for f in found: print("  "+f)
    else: print(color("[-] No recognized flag format detected.",C.YELLOW))
    if plain:
        print(color("[+] Possible plaintext:",C.GREEN))
        for x in plain: print(f"  {x['text']}\n  {x['score']}/100 | {' -> '.join(x['path'])}")
    else: print("No strong plaintext candidate. Use challenge hints to guide analysis.")
    print(f"\nDecoded states: {len(layers)} | Cipher candidates: {len(ciphers)} | Flags: {len(found)}")
    print(color("="*68,C.CYAN))
    return all_items

def export_report(results,path):
    try:
        payload={"tool":"YCI - Yoka Crypto-Tool","version":VERSION,
                 "generated":datetime.now().astimezone().isoformat(),"results":results}
        Path(path).write_text(json.dumps(payload,indent=2,ensure_ascii=False),encoding="utf-8")
        print(color(f"[+] JSON report saved: {path}",C.GREEN))
    except OSError as e: print(color(f"[!] Save failed: {e}",C.RED))

def read_file(path):
    with open(path,"r",encoding="utf-8-sig") as f: data=f.read(MAX_INPUT_SIZE+1)
    if len(data)>MAX_INPUT_SIZE: raise ValueError("File exceeds size limit.")
    return data.strip()

def help_menu():
    print("""
YCI COMMANDS
  help              Show commands
  exit / quit       Exit
  :file <path>      Analyze a UTF-8 text file
  :save <path>      Save latest report as JSON
  :clear            Clear terminal
  :info             Toolkit information
  <text>            Analyze encoded text

DECODERS: Base64, Base32, Base16/Hex, Base85, Base58, Binary,
Decimal, URL, HTML, Morse, ROT13, ROT47, Reverse, Atbash.

CIPHERS: Caesar shifts 1-25 and single-byte XOR. Cipher analysis
runs on intermediate decoded layers as well as the original.
Scores are heuristics, not probabilities or proof of a flag.
""")

def main():
    print(color(BANNER,C.PURPLE,C.BOLD))
    print(color(f"YCI v{VERSION} | Ready for analysis",C.GREEN))
    print("Type 'help' for available commands.")
    last=[]
    while True:
        try:
            line=input(color("\nYCI@decoder",C.GREEN)+color(" > ",C.BOLD)).strip()
            if not line: continue
            low=line.lower()
            if low in ("exit","quit"): print("Closing Yoka Crypto-Tool..."); break
            elif low=="help": help_menu()
            elif low==":info": print(f"YCI v{VERSION} | Python {sys.version.split()[0]} | {len(DECODERS)} decoders | depth {MAX_DEPTH} | states {MAX_STATES}")
            elif low==":clear": os.system("cls" if os.name=="nt" else "clear"); print(color(BANNER,C.PURPLE,C.BOLD))
            elif low.startswith(":file "):
                path=line[6:].strip().strip('"').strip("'")
                try: last=analyze(read_file(path))
                except (OSError,UnicodeError,ValueError) as e: print(color(f"[!] File error: {e}",C.RED))
            elif low.startswith(":save "):
                path=line[6:].strip().strip('"').strip("'")
                if last: export_report(last,path)
                else: print(color("[!] No report to save.",C.YELLOW))
            else: last=analyze(line)
        except KeyboardInterrupt: print("\n[!] Interrupted. Type 'exit' to quit.")
        except EOFError: print("\nExiting YCI..."); break

def cli():
    parser=argparse.ArgumentParser(description="YCI — Yoka Crypto-Tool")
    parser.add_argument("-f","--file",help="Analyze a UTF-8 text file")
    parser.add_argument("--no-color",action="store_true",help="Disable terminal colors")
    args=parser.parse_args()
    global USE_COLOR
    if args.no_color: USE_COLOR=False
    if args.file:
        try: print(color(BANNER,C.PURPLE,C.BOLD)); analyze(read_file(args.file))
        except (OSError,UnicodeError,ValueError) as e: print(color(f"[!] Error: {e}",C.RED)); return 1
    else: main()
    return 0

if __name__=="__main__":
    raise SystemExit(cli())
