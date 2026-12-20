"""Deliberately simple seed app (standard library only). Run: python3 app.py  ->  http://localhost:8000
It has NO consent checks and NO erasure logic. That is your job."""
import sqlite3, json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from privacy_engine.db import init_governance_tables
from privacy_engine.middleware import check_marketing_send, filter_admin_export
from privacy_engine.router import handle_privacy_get, handle_privacy_post
init_governance_tables()
HERE=os.path.dirname(os.path.abspath(__file__)); DB=os.path.join(HERE,"shop.db")
def q(sql,a=()):
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; r=[dict(x) for x in c.execute(sql,a)]; c.close(); return r
def log(f,line): open(os.path.join(HERE,"logs",f),"a").write(time.strftime("%Y-%m-%d %H:%M:%S ")+line+"\n")
class H(BaseHTTPRequestHandler):
    def out(self,code,obj): b=json.dumps(obj,indent=1).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if handle_privacy_get(self): return
        p=self.path.split("?")[0].strip("/").split("/")
        if p[:2]==["api","users"] and len(p)==3:
            r=q("SELECT * FROM users WHERE id=?",(p[2],)); log("access.log","admin=staff_1 GET /api/users/%s rows=%d"%(p[2],len(r))); return self.out(200,r[0] if r else {})
        if p[:2]==["api","orders"] and len(p)==3: return self.out(200,q("SELECT * FROM orders WHERE user_id=?",(p[2],)))
        if p==["api","admin","export"]:
            t=(self.path.split("table=")+["users"])[1].split("&")[0]
            if t not in("users","orders","tickets"): return self.out(400,{"error":"table"})
            r=q("SELECT * FROM %s"%t); r=filter_admin_export(t,r); log("access.log","admin=staff_9 GET /api/admin/export?table=%s rows=%d"%(t,len(r))); return self.out(200,r)
        self.out(404,{"error":"not found"})
    def do_POST(self):
        if handle_privacy_post(self): return
        p=self.path.strip("/").split("/")
        if p[:3]==["api","marketing","send"] and len(p)==4:   # the action consent must be able to block
            ok,code,err=check_marketing_send(p[3])
            if not ok: return self.out(code,err)
            r=q("SELECT * FROM users WHERE id=?",(p[3],))
            if not r: return self.out(404,{})
            log("app.log","INFO marketing_sms_sent user=%s name=%s phone=%s"%(p[3],r[0]["name"],r[0]["phone"])); return self.out(200,{"sent_to":r[0]["phone"],"message":"Festive offer for you!"})
        self.out(404,{"error":"not found"})
    def log_message(self,*a): pass
if __name__=="__main__":
    port=int(os.environ.get("PORT","8000"))
    print(f"Seed app on http://0.0.0.0:{port}")
    ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
