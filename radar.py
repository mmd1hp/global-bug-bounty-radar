import argparse
import csv
import io
import json
import math
import os
import re
import time
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from html import unescape
from http.client import HTTPSConnection
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import feedparser

CFG = json.loads(Path("config.json").read_text())
STATE = Path("history.json")
STOP = set("of to the and in on by for with as a an is how new security vulnerability vulnerabilities from via into this that using can allows issue remote attackers authenticated user users arbitrary affected product versions before through blog release releases version has have was were are may it at no".split())
DOMAINS = {"AI":r"\b(?:ai|llm|agentic|prompt injection|machine learning)\b","web":r"browser|cross.site|web application|session","API":r"\bapi\b|graphql|endpoint","cloud":r"cloud|container|kubernetes|iam","mobile":r"android|ios\b|mobile"}
PROGRAM = r"bug bounty|bug hunters|reward program|vulnerability rewards|bounty program"
LAB = "https://owasp.org/www-project-juice-shop/"


def fetch(url):
    for attempt in range(2):
        try:
            with urlopen(Request(url,headers={"User-Agent":"GlobalBugBountyRadar/1.0"}),timeout=15) as response:
                data=response.read(5000001)
                if len(data)>5000000: raise ValueError("size limit")
                return data
        except HTTPError as exc:
            if attempt or exc.code not in (502,503,504): raise
        except (TimeoutError,URLError):
            if attempt: raise
        time.sleep(2)


def record(title,url,day,**extra):
    title=" ".join(unescape(re.sub("<[^>]*>"," ",title or "")).split())[:240]
    if not title or urlsplit(url).scheme!="https" or not urlsplit(url).hostname:
        raise ValueError("invalid record")
    return dict(title=title,url=url,date=str(date.fromisoformat(day[:10])),**extra)


def collect(name,kind,endpoint):
    if kind=="disclosed":
        index=csv.DictReader(io.StringIO(fetch(endpoint).decode("utf-8-sig")))
        result=[]
        for item in list(index)[:8]:
            if not re.fullmatch(r"hackerone\.com/reports/\d+",item["link"]): continue
            link="https://"+item["link"]
            obj=json.loads(fetch(link+".json"))
            if obj.get("public") and obj.get("disclosed_at"):
                weakness=(obj.get("weakness") or {}).get("name")
                result.append(record(obj["title"],link,obj["disclosed_at"],classes=[weakness] if weakness else [],severity=obj.get("severity_rating"),votes=obj.get("vote_count") or 0,paid=obj.get("has_bounty?")))
            time.sleep(1)
        return result
    if kind=="kev":
        return [record(r["vulnerabilityName"],"https://www.cve.org/CVERecord?id="+r["cveID"],r["dateAdded"],identifier=r["cveID"],classes=r.get("cwes",[])) for r in json.loads(fetch(endpoint))["vulnerabilities"]]
    if kind=="tool":
        base="https://api.github.com/repos/"+endpoint
        repo=json.loads(fetch(base))
        releases=json.loads(fetch(base+"/releases?per_page=8"))
        return [record(repo["name"]+" "+r["tag_name"],r["html_url"],r["published_at"],purpose=repo["description"],license=(repo.get("license") or {}).get("spdx_id"),stars=repo["stargazers_count"],repo=repo["html_url"]) for r in releases if not r["draft"]]
    raw=fetch(endpoint)
    if kind=="advisory":
        return [record(r["summary"],r["html_url"],r["published_at"],classes=[c["name"] for c in r["cwes"]],severity=r["severity"],identifier=r.get("cve_id") or r["ghsa_id"]) for r in json.loads(raw) if not r["withdrawn_at"]]
    feed=feedparser.parse(raw)
    if not feed.entries: raise ValueError("empty feed")
    rows=[]
    for item in feed.entries[:100]:
        stamp=item.get("published_parsed") or item.get("updated_parsed")
        if stamp and item.get("link","").startswith("https://"):
            rows.append(record(item.get("title"),item.link,date(*stamp[:3]).isoformat()))
    return rows


def friday(day):
    return day-timedelta(days=(day.weekday()-4)%7)


def terms(row):
    if row.get("classes"): return set(row["classes"])
    words=re.findall(r"[a-z][a-z0-9-]+",row["title"].lower())
    return {" ".join(words[i:i+n]) for n in (1,2,3) for i in range(len(words)-n+1)
            if all(w not in STOP and len(w)>2 for w in words[i:i+n])}


def rank(rows,prior,baseline,end):
    groups=defaultdict(list)
    for i,r in enumerate(rows):
        if r["kind"] not in ("program","tool"):
            for term in terms(r): groups[term].append(i)
    used=set()
    ranked=[]
    for term,ids in sorted(groups.items(),key=lambda x:(-len(x[1]),-len(x[0].split()),x[0])):
        docs=[rows[i] for i in ids]
        if tuple(ids) in used or (len(ids)<2 and not docs[0].get("classes")): continue
        used.add(tuple(ids))
        names={d["source"] for d in docs}
        n=len(ids)
        delta=n-prior.get(term,0) if baseline else None
        sev=[{"critical":1,"high":.75,"medium":.5,"low":.25}[d["severity"]] for d in docs if d.get("severity") in ("critical","high","medium","low")]
        kinds={d["kind"] for d in docs}
        ages=[(end-date.fromisoformat(d["date"])).days for d in docs]
        signals=dict(growth=min(1,max(0,delta)/4) if baseline else None,relevance=float("disclosed" in kinds or any(re.search(PROGRAM,d["title"],re.I) for d in docs)),independence=min(len(names)/3,1),novelty=float(term not in prior) if baseline else None,impact=max(sev,default=None),disclosure=float("disclosed" in kinds),activity=min(1,sum(d.get("votes",0) for d in docs)/30) if any("votes" in d for d in docs) else None,freshness=max(0,1-min(ages)/7))
        w=CFG["weights"]
        den=sum(w[k] for k,v in signals.items() if v is not None)
        score=round(100*sum(w[k]*v for k,v in signals.items() if v is not None)/den,1) if den else 0
        ranked.append(dict(term=term,n=n,delta=delta,score=score,sources=len(names),example=docs[0],idf=n*math.log((1+len(rows))/(1+n))))
    return sorted(ranked,key=lambda x:(-x["score"],-x["idf"],x["term"]))


def reference(r):
    extra=[]
    areas=[label for label,pattern in DOMAINS.items() if re.search(pattern,r["title"],re.I)]
    if areas: extra.append(", ".join(areas))
    if r.get("classes"): extra.append(", ".join(r["classes"]))
    if r.get("severity"): extra.append(r["severity"]+" severity")
    if r.get("paid") is True: extra.append("bounty confirmed")
    return f"{r['date']} · {r['source']} · {r['title']} <{r['url']}>"+"".join(" · "+s for s in extra)


def digest(rows,topics,end):
    channels=defaultdict(list)
    for r in sorted(rows,key=lambda d:d["date"],reverse=True):
        kind=r["kind"]
        line=reference(r)
        if kind=="tool":
            line+=f" · {r['purpose']} · license {r['license'] or 'unknown'} · {r['stars']} stars · hardware unknown"
        channel={"advisory":"cve-alerts","program":"bugbounty-news","research":"security-research","disclosed":"disclosed-reports","tool":"hacking-tools","platform":"bugbounty-news"}[kind]
        channels[channel].append(line)
        if kind=="program":
            if re.search("launch|introduc|announc",r["title"],re.I): channels["new-programs"].append(line)
            if re.search("scope|expand|in.scope",r["title"],re.I): channels["scope-updates"].append(line)
        if kind!="program" and re.search(DOMAINS["AI"],r["title"],re.I): channels["ai-security"].append(line)
        if kind=="research" and re.search("method|analysis|testing|measurement",r["title"],re.I): channels["emerging-techniques"].append(line)
    for t in topics[:12]:
        d=t["example"]
        confidence="medium" if t["sources"]>=2 else "low"
        delta=t["delta"] if t["delta"] is not None else "unknown"
        label="Learn now" if confidence=="medium" and (t["delta"] or 0)>0 else "Monitor closely"
        line=f"{t['term']} · {t['score']}/100 · {t['n']} mentions · change {delta} · {confidence} confidence. {reference(d)}"
        channels["new-vulnerabilities"].append(line)
        if (t["delta"] or 0)>0: channels["early-signals"].append(line)
        channels["worth-learning"].append(label+" — "+line)
    exercise=["Compare the roles in the local demo and draw its access-control model.","Trace how the local demo represents a signed-in session using browser developer tools.","Map the data fields in one normal local API request and response."][end.toordinal()//7%3]
    channels["worth-learning"].insert(0,f"Practice in an authorized lab — {exercise} Use your own OWASP Juice Shop. Beginner, basic HTTP, about 20 minutes. {LAB}")
    order="bugbounty-news disclosed-reports scope-updates new-programs new-vulnerabilities emerging-techniques hacking-tools security-research cve-alerts ai-security early-signals worth-learning".split()
    return channels,"\n\n".join("## "+key+"\n\n"+"\n\n".join(channels[key][:4] or ["No qualifying observations."]) for key in order)


def publish(messages, state, key):
    hooks=json.loads(os.getenv("DISCORD_WEBHOOKS") or "{}")
    sent=state["sent"].setdefault(key,[])
    errors=[]
    for ch,lines in messages.items():
        if ch not in hooks or not lines or ch in sent: continue
        match=re.fullmatch(r"https://discord\.com(/api/webhooks/\d+/[\w-]+)",hooks[ch])
        if not match:
            errors.append(ch)
            continue
        conn=HTTPSConnection("discord.com",timeout=15)
        try:
            content="\n\n".join(lines[:3])[:1950]
            conn.request("POST",match[1]+"?wait=true",json.dumps({"content":content,"allowed_mentions":{"parse":[]}}),{"Content-Type":"application/json","User-Agent":"GlobalBugBountyRadar/1"})
            if conn.getresponse().status!=200: raise ValueError("delivery")
            sent.append(ch)
            save(state)
        except (OSError,ValueError):
            errors.append(ch)
        finally:
            conn.close()
    if errors: raise SystemExit("Delivery pending: "+", ".join(errors))


def save(state):
    tmp=STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state,separators=(",",":")),encoding="utf8")
    tmp.replace(STATE)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--publish",action="store_true")
    args=parser.parse_args()
    today=datetime.now(timezone.utc).date()
    start=friday(today)
    end=start-timedelta(days=1)
    cutoff=str(start-timedelta(weeks=CFG["weeks"]))
    state=json.loads(STATE.read_text(encoding="utf8")) if STATE.exists() else {"items":{},"sent":{},"coverage":{}}
    ok=[]
    for name,kind,url in CFG["sources"]:
        try:
            if kind=="policy":
                batch=[]
                snapshots=state.setdefault("policies",{})
                for p in json.loads(fetch(url))["items"]:
                    if not p["public"] or not re.fullmatch(r"[a-zA-Z0-9-]+",p["slug"]): continue
                    link="https://yeswehack.com/programs/"+p["slug"]
                    current={k:p.get(k) for k in ("scopes_count","bounty_reward_min","bounty_reward_max")}
                    previous=snapshots.get(link,{})
                    changes=[f"{k} {previous[k]} → {v}" for k,v in current.items() if v is not None and previous.get(k) is not None and previous[k]!=v]
                    if changes: batch.append(record(p["title"]+" · "+", ".join(changes),link,str(today)))
                    snapshots[link]=current
            else:
                batch=collect(name,kind,url)
            for r in batch:
                if kind=="tool":
                    state.setdefault("repository_stars",{}).setdefault(str(start),{})[r["repo"]]=r["stars"]
                if not cutoff<=r["date"]<=str(today): continue
                actual=kind
                if kind=="policy": actual="program"
                if kind=="kev": actual="advisory"
                if kind=="platform" and re.search(PROGRAM,r["title"],re.I): actual="program"
                elif name=="Google Bug Hunters": continue
                identity=name+"|"+(r.get("identifier") or r["url"])+(r["date"] if kind=="policy" else "")
                state["items"][identity]=dict(r,kind=actual,source=name)
            ok.append(name)
            print(name,len(batch))
        except Exception as exc:
            print(name,"unavailable",type(exc).__name__,getattr(exc,"code",""))
    if not ok: raise SystemExit("No sources available")
    state["coverage"][str(today)]=sorted(set(ok))
    state["items"]={k:r for k,r in state["items"].items() if r["date"]>=cutoff}
    for key in ("sent","coverage","repository_stars"):
        state.setdefault(key,{})
        state[key]={k:v for k,v in state[key].items() if k>=cutoff}
    def sample(offset):
        last=end-timedelta(weeks=offset)
        return [r for r in state["items"].values() if str(last-timedelta(days=6))<=r["date"]<=str(last)]
    previous=sample(1)
    baseline=all(state["coverage"].get(str(end-timedelta(days=i)))==sorted(name for name,_,_ in CFG["sources"]) for i in range(14))
    prev=Counter(t for r in previous if r["kind"] not in ("tool","program") for t in terms(r))
    rows=sample(0)
    topics=rank(rows,prev,baseline,end)
    trends=state.setdefault("trends",{})
    last=trends.get(str(start-timedelta(weeks=1)),{})
    for t in topics:
        old=last.get(t["term"],{}).get("delta")
        t["acceleration"]=t["delta"]-old if old is not None and t["delta"] is not None else None
    trends[str(start)]={t["term"]:{k:t[k] for k in ("n","score","delta","acceleration")} for t in topics[:100]}
    state["trends"]={k:v for k,v in trends.items() if k>=cutoff}
    channels,body=digest(rows,topics,end)
    header=f"# Bug Bounty Radar · week ending {end}\n\n{len(rows)} dated observations. Growth uses two fully observed weeks. Rankings are research signals.\n\n"
    Path("weekly.md").write_text(header+body,encoding="utf8")
    save(state)
    if args.publish:
        link="https://github.com/"+os.environ["GITHUB_REPOSITORY"]+"/blob/main/weekly.md"
        channels["weekly-report"]=[header.strip(),link]+channels["new-vulnerabilities"][:1]
        publish(channels,state,str(start))


if __name__=="__main__": main()

