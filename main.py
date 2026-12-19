import os, sqlite3, secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from passlib.context import CryptContext
from jose import jwt, JWTError

DB=os.getenv('DATABASE_PATH','iqueue.db')
SECRET=os.getenv('SECRET_KEY')
if not SECRET: SECRET=secrets.token_urlsafe(48)
ALGO='HS256'; pwd=CryptContext(schemes=['bcrypt'],deprecated='auto')
app=FastAPI(title='Biznest iQueue API',version='2.1.0')
app.add_middleware(CORSMiddleware,allow_origins=os.getenv('CORS_ORIGINS','*').split(','),allow_credentials=True,allow_methods=['*'],allow_headers=['*'])

def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def init():
 c=db(); q=c.cursor()
 q.executescript('''
 CREATE TABLE IF NOT EXISTS saccos(id INTEGER PRIMARY KEY,name TEXT NOT NULL,registration_no TEXT,phone TEXT);
 CREATE TABLE IF NOT EXISTS branches(id INTEGER PRIMARY KEY,sacco_id INTEGER NOT NULL,name TEXT NOT NULL,location TEXT,FOREIGN KEY(sacco_id) REFERENCES saccos(id));
 CREATE TABLE IF NOT EXISTS termini(id INTEGER PRIMARY KEY,sacco_id INTEGER NOT NULL,branch_id INTEGER,name TEXT NOT NULL,location TEXT,FOREIGN KEY(sacco_id) REFERENCES saccos(id));
 CREATE TABLE IF NOT EXISTS routes(id INTEGER PRIMARY KEY,sacco_id INTEGER NOT NULL,origin TEXT NOT NULL,destination TEXT NOT NULL,fare REAL DEFAULT 0,FOREIGN KEY(sacco_id) REFERENCES saccos(id));
 CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,full_name TEXT NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL,sacco_id INTEGER,branch_id INTEGER);
 CREATE TABLE IF NOT EXISTS vehicles(id INTEGER PRIMARY KEY,sacco_id INTEGER NOT NULL,branch_id INTEGER,registration TEXT UNIQUE NOT NULL,driver_name TEXT,status TEXT NOT NULL DEFAULT 'Available');
 CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,ticket_no TEXT UNIQUE NOT NULL,sacco_id INTEGER NOT NULL,terminus_id INTEGER,route_id INTEGER,passenger_name TEXT NOT NULL,phone TEXT NOT NULL,passengers INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'Waiting',created_at TEXT NOT NULL,vehicle_id INTEGER,dispatched_at TEXT);
 ''')
  
class Login(BaseModel): username:str; password:str
class Sacco(BaseModel): name:str; registration_no:Optional[str]=None; phone:Optional[str]=None
class Branch(BaseModel): sacco_id:int; name:str; location:Optional[str]=None
class Terminus(BaseModel): sacco_id:int; branch_id:Optional[int]=None; name:str; location:Optional[str]=None
class Route(BaseModel): sacco_id:int; origin:str; destination:str; fare:float=0
class UserIn(BaseModel): username:str; full_name:str; password:str=Field(min_length=10); role:str; sacco_id:Optional[int]=None; branch_id:Optional[int]=None
class Vehicle(BaseModel): sacco_id:int; branch_id:Optional[int]=None; registration:str; driver_name:Optional[str]=None
class Ticket(BaseModel): sacco_id:int; terminus_id:Optional[int]=None; route_id:Optional[int]=None; passenger_name:str; phone:str; passengers:int=Field(ge=1,le=20)
class Dispatch(BaseModel): vehicle_id:int
 
    admin_password = os.getenv('ADMIN_PASSWORD')

    if admin_password:
        admin = q.execute(
            'SELECT id FROM users WHERE username=?',
            ('admin',)
        ).fetchone()

        if admin:
            q.execute(
                'UPDATE users SET password_hash=? WHERE username=?',
                (pwd.hash(admin_password), 'admin')
            )
        else:
            q.execute(
                'INSERT INTO users(username,full_name,password_hash,role) VALUES(?,?,?,?)',
                ('admin', 'Platform Administrator', pwd.hash(admin_password), 'platform_admin')
            )

    c.commit()
    c.close()


init()
def rowdict(r): return dict(r) if r else None
def auth(authorization:str=Header(default='')):
 if not authorization.startswith('Bearer '): raise HTTPException(401,'Sign in required')
 try: p=jwt.decode(authorization[7:],SECRET,algorithms=[ALGO]); c=db(); u=c.execute('SELECT * FROM users WHERE id=?',(p['uid'],)).fetchone(); c.close()
 except Exception: u=None
 if not u: raise HTTPException(401,'Invalid or expired session')
 return rowdict(u)
def allowed(u,roles=None):
 if roles and u['role'] not in roles: raise HTTPException(403,'Insufficient permissions')
 return u
def scoped(sql,args,u):
 if u['role']!='platform_admin': sql += ' AND sacco_id=?'; args.append(u['sacco_id'])
 return sql,args
@app.get('/health')
def health(): return {'service':'Biznest iQueue API','version':'2.1.0','status':'ok'}
@app.post('/auth/login')
def login(x:Login):
 c=db(); u=c.execute('SELECT * FROM users WHERE username=?',(x.username,)).fetchone(); c.close()
 if not u or not pwd.verify(x.password,u['password_hash']): raise HTTPException(401,'Incorrect username or password')
 tok=jwt.encode({'uid':u['id'],'exp':datetime.now(timezone.utc)+timedelta(hours=10)},SECRET,algorithm=ALGO)
 return {'access_token':tok,'token_type':'bearer','user':{'id':u['id'],'username':u['username'],'full_name':u['full_name'],'role':u['role'],'sacco_id':u['sacco_id']}}
@app.get('/public/saccos')
def public_saccos():
 c=db(); r=[rowdict(x) for x in c.execute('SELECT id,name FROM saccos ORDER BY name')];c.close();return r
@app.get('/public/termini')
def public_termini(sacco_id:int):
 c=db();r=[rowdict(x) for x in c.execute('SELECT id,name FROM termini WHERE sacco_id=? ORDER BY name',(sacco_id,))];c.close();return r
@app.get('/public/routes')
def public_routes(sacco_id:int):
 c=db();r=[rowdict(x) for x in c.execute('SELECT id,origin,destination,fare FROM routes WHERE sacco_id=? ORDER BY origin,destination',(sacco_id,))];c.close();return r
@app.post('/tickets')
def create_ticket(x:Ticket):
 c=db();
 if not c.execute('SELECT 1 FROM saccos WHERE id=?',(x.sacco_id,)).fetchone(): c.close();raise HTTPException(400,'Unknown SACCO')
 if x.route_id and not c.execute('SELECT 1 FROM routes WHERE id=? AND sacco_id=?',(x.route_id,x.sacco_id)).fetchone(): c.close();raise HTTPException(400,'Route does not belong to selected SACCO')
 if x.terminus_id and not c.execute('SELECT 1 FROM termini WHERE id=? AND sacco_id=?',(x.terminus_id,x.sacco_id)).fetchone(): c.close();raise HTTPException(400,'Terminus does not belong to selected SACCO')
 seq=c.execute('SELECT COUNT(*) FROM tickets').fetchone()[0]+1; no=f'IQ-{seq:06d}'; now=datetime.now(timezone.utc).isoformat()
 cur=c.execute('INSERT INTO tickets(ticket_no,sacco_id,terminus_id,route_id,passenger_name,phone,passengers,created_at) VALUES(?,?,?,?,?,?,?,?)',(no,x.sacco_id,x.terminus_id,x.route_id,x.passenger_name.strip(),x.phone.strip(),x.passengers,now)); tid=cur.lastrowid
 pos=c.execute("SELECT COUNT(*) FROM tickets WHERE sacco_id=? AND status='Waiting' AND id<=?",(x.sacco_id,tid)).fetchone()[0]
 c.commit();c.close();return {'id':tid,'ticket_no':no,'status':'Waiting','position':pos}
@app.get('/tickets/{tid}')
def ticket_status(tid:int):
 c=db();t=c.execute('SELECT * FROM tickets WHERE id=?',(tid,)).fetchone()
 if not t:c.close();raise HTTPException(404,'Ticket not found')
 pos=c.execute("SELECT COUNT(*) FROM tickets WHERE sacco_id=? AND status='Waiting' AND id<=?",(t['sacco_id'],tid)).fetchone()[0] if t['status']=='Waiting' else None;c.close();return {**rowdict(t),'position':pos}
@app.get('/queues')
def queues(u=Depends(auth)):
 c=db();sql="SELECT t.*,r.origin,r.destination FROM tickets t LEFT JOIN routes r ON r.id=t.route_id WHERE t.status='Waiting'";args=[]
 if u['role']!='platform_admin':sql+=' AND t.sacco_id=?';args.append(u['sacco_id'])
 sql+=' ORDER BY t.created_at,t.id'; rows=[rowdict(x) for x in c.execute(sql,args)];
 for i,x in enumerate(rows,1):x['position']=i
 c.close();return rows
@app.post('/tickets/{tid}/dispatch')
def dispatch(tid:int,x:Dispatch,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin','dispatcher']);c=db();t=c.execute('SELECT * FROM tickets WHERE id=?',(tid,)).fetchone();v=c.execute('SELECT * FROM vehicles WHERE id=?',(x.vehicle_id,)).fetchone()
 if not t or (u['role']!='platform_admin' and t['sacco_id']!=u['sacco_id']):c.close();raise HTTPException(404,'Ticket not found')
 if not v or v['sacco_id']!=t['sacco_id'] or v['status']!='Available':c.close();raise HTTPException(400,'Vehicle is not available for this SACCO')
 now=datetime.now(timezone.utc).isoformat();c.execute("UPDATE tickets SET status='Dispatched',vehicle_id=?,dispatched_at=? WHERE id=?",(v['id'],now,tid));c.execute("UPDATE vehicles SET status='On Trip' WHERE id=?",(v['id'],));c.commit();c.close();return {'ok':True,'ticket_id':tid}
@app.post('/tickets/{tid}/complete')
def complete_trip(tid:int,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin','dispatcher'])
 c=db()
 t=c.execute('SELECT * FROM tickets WHERE id=?',(tid,)).fetchone()

 if not t or (u['role']!='platform_admin' and t['sacco_id']!=u['sacco_id']):
  c.close()
  raise HTTPException(404,'Ticket not found')

 if t['status']!='Dispatched':
  c.close()
  raise HTTPException(400,'Trip is not active')

 c.execute("UPDATE tickets SET status='Completed' WHERE id=?",(tid,))
 c.execute("UPDATE vehicles SET status='Available' WHERE id=? AND sacco_id=?",(t['vehicle_id'],t['sacco_id']))
 c.commit()
 c.close()
 return {'ok':True,'message':'Trip completed'}
@app.get('/saccos')
def list_saccos(u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);c=db();sql='SELECT * FROM saccos';args=[]
 if u['role']!='platform_admin':sql+=' WHERE id=?';args=[u['sacco_id']]
 r=[rowdict(x) for x in c.execute(sql,args)];c.close();return r
@app.post('/saccos')
def add_sacco(x:Sacco,u=Depends(auth)):
 allowed(u,['platform_admin']);c=db();cur=c.execute('INSERT INTO saccos(name,registration_no,phone) VALUES(?,?,?)',(x.name,x.registration_no,x.phone));c.commit();i=cur.lastrowid;c.close();return {'id':i}
@app.post('/branches')
def add_branch(x:Branch,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);c=db();cur=c.execute('INSERT INTO branches(sacco_id,name,location) VALUES(?,?,?)',(x.sacco_id,x.name,x.location));c.commit();i=cur.lastrowid;c.close();return {'id':i}
@app.post('/termini')
def add_terminus(x:Terminus,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);c=db();cur=c.execute('INSERT INTO termini(sacco_id,branch_id,name,location) VALUES(?,?,?,?)',(x.sacco_id,x.branch_id,x.name,x.location));c.commit();i=cur.lastrowid;c.close();return {'id':i}
@app.post('/routes')
def add_route(x:Route,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);c=db();cur=c.execute('INSERT INTO routes(sacco_id,origin,destination,fare) VALUES(?,?,?,?)',(x.sacco_id,x.origin,x.destination,x.fare));c.commit();i=cur.lastrowid;c.close();return {'id':i}
@app.post('/users')
def add_user(x:UserIn,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);
 if x.role not in ['platform_admin','sacco_admin','dispatcher','driver']:raise HTTPException(400,'Invalid role')
 if u['role']=='sacco_admin' and (x.sacco_id!=u['sacco_id'] or x.role=='platform_admin'):raise HTTPException(403,'Cannot create accounts outside your SACCO')
 c=db()
 try:cur=c.execute('INSERT INTO users(username,full_name,password_hash,role,sacco_id,branch_id) VALUES(?,?,?,?,?,?)',(x.username,x.full_name,pwd.hash(x.password),x.role,x.sacco_id,x.branch_id));c.commit();i=cur.lastrowid
 except sqlite3.IntegrityError:c.close();raise HTTPException(409,'Username already exists')
 c.close();return {'id':i,'username':x.username}
@app.get('/users')
def list_users(u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);c=db();sql='SELECT id,username,full_name,role,sacco_id,branch_id FROM users';args=[]
 if u['role']!='platform_admin':sql+=' WHERE sacco_id=?';args=[u['sacco_id']]
 r=[rowdict(x) for x in c.execute(sql,args)];c.close();return r
@app.post('/vehicles')
def add_vehicle(x:Vehicle,u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin']);c=db()
 try:cur=c.execute('INSERT INTO vehicles(sacco_id,branch_id,registration,driver_name) VALUES(?,?,?,?)',(x.sacco_id,x.branch_id,x.registration.upper(),x.driver_name));c.commit();i=cur.lastrowid
 except sqlite3.IntegrityError:c.close();raise HTTPException(409,'Vehicle registration already exists')
 c.close();return {'id':i,'registration':x.registration.upper()}
@app.get('/vehicles')
def list_vehicles(u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin','dispatcher','driver']);c=db();sql='SELECT * FROM vehicles';args=[]
 if u['role']!='platform_admin':sql+=' WHERE sacco_id=?';args=[u['sacco_id']]
 r=[rowdict(x) for x in c.execute(sql,args)];c.close();return r
@app.get('/trips/active')
def active_trips(u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin','dispatcher'])
 c=db()
 sql="SELECT id,ticket_no,passenger_name,vehicle_id,sacco_id FROM tickets WHERE status='Dispatched'"
 args=[]
 if u['role']!='platform_admin':
  sql+=' AND sacco_id=?'
  args.append(u['sacco_id'])
 rows=[rowdict(x) for x in c.execute(sql,args)]
 c.close()
 return rows
@app.post('/trips/{ticket_id}/complete')
def finish_trip(ticket_id: int, u=Depends(auth)):
 allowed(u,['platform_admin','sacco_admin','dispatcher'])

 c=db()
 t=c.execute(
  'SELECT * FROM tickets WHERE id=?',
  (ticket_id,)
 ).fetchone()

 if not t or (
  u['role']!='platform_admin'
  and t['sacco_id']!=u['sacco_id']
 ):
  c.close()
  raise HTTPException(404,'Active trip not found')

 if t['status']!='Dispatched':
  c.close()
  raise HTTPException(400,'Trip is not active')

 c.execute(
  "UPDATE tickets SET status='Completed' WHERE id=?",
  (ticket_id,)
 )

 c.execute(
  "UPDATE vehicles SET status='Available' WHERE id=?",
  (t['vehicle_id'],)
 )

 c.commit()
 c.close()

 return {'message':'Trip completed successfully'}
@app.get('/reports/summary')
def report(u=Depends(auth)):
 c=db();sql='SELECT status,COUNT(*) count,COALESCE(SUM(passengers),0) passengers FROM tickets';args=[]
 if u['role']!='platform_admin':sql+=' WHERE sacco_id=?';args=[u['sacco_id']]
 sql+=' GROUP BY status';rows=[rowdict(x) for x in c.execute(sql,args)];c.close();return {'tickets_by_status':rows,'generated_at':datetime.now(timezone.utc).isoformat()}
@app.get('/')
def home(): return FileResponse('index.html')
