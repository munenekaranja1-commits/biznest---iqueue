import os
import sqlite3
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from passlib.context import CryptContext
from jose import jwt

# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------
DB = os.getenv("DATABASE_PATH", "iqueue.db")
SECRET = os.getenv("SECRET_KEY")
if not SECRET:
    # Set SECRET_KEY in Render for stable sessions across restarts.
    SECRET = secrets.token_urlsafe(48)

ALGO = "HS256"
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

app = FastAPI(title="Biznest iQueue API", version="2.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------
def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init():
    conn = db()
    q = conn.cursor()

    q.executescript(
        """
        CREATE TABLE IF NOT EXISTS saccos (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            registration_no TEXT,
            phone TEXT
        );

        CREATE TABLE IF NOT EXISTS branches (
            id INTEGER PRIMARY KEY,
            sacco_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            location TEXT,
            FOREIGN KEY(sacco_id) REFERENCES saccos(id)
        );

        CREATE TABLE IF NOT EXISTS termini (
            id INTEGER PRIMARY KEY,
            sacco_id INTEGER NOT NULL,
            branch_id INTEGER,
            name TEXT NOT NULL,
            location TEXT,
            FOREIGN KEY(sacco_id) REFERENCES saccos(id),
            FOREIGN KEY(branch_id) REFERENCES branches(id)
        );

        CREATE TABLE IF NOT EXISTS routes (
            id INTEGER PRIMARY KEY,
            sacco_id INTEGER NOT NULL,
            origin TEXT NOT NULL,
            destination TEXT NOT NULL,
            fare REAL DEFAULT 0,
            FOREIGN KEY(sacco_id) REFERENCES saccos(id)
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            sacco_id INTEGER,
            branch_id INTEGER
        );

        CREATE TABLE IF NOT EXISTS vehicles (
            id INTEGER PRIMARY KEY,
            sacco_id INTEGER NOT NULL,
            branch_id INTEGER,
            registration TEXT UNIQUE NOT NULL,
            driver_name TEXT,
            status TEXT NOT NULL DEFAULT 'Available',
            FOREIGN KEY(sacco_id) REFERENCES saccos(id)
        );

        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY,
            ticket_no TEXT UNIQUE NOT NULL,
            sacco_id INTEGER NOT NULL,
            terminus_id INTEGER,
            route_id INTEGER,
            passenger_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            passengers INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'Waiting',
            created_at TEXT NOT NULL,
            vehicle_id INTEGER,
            dispatched_at TEXT,
            FOREIGN KEY(sacco_id) REFERENCES saccos(id),
            FOREIGN KEY(terminus_id) REFERENCES termini(id),
            FOREIGN KEY(route_id) REFERENCES routes(id),
            FOREIGN KEY(vehicle_id) REFERENCES vehicles(id)
        );
        """
    )

    # Create or refresh the initial platform administrator when configured.
    admin_password = os.getenv("ADMIN_PASSWORD")
    if admin_password:
        admin = q.execute(
            "SELECT id FROM users WHERE username=?",
            ("admin",),
        ).fetchone()

        if admin:
            q.execute(
                "UPDATE users SET password_hash=?, role=? WHERE username=?",
                (pwd.hash(admin_password), "platform_admin", "admin"),
            )
        else:
            q.execute(
                """
                INSERT INTO users
                (username, full_name, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "admin",
                    "Platform Administrator",
                    pwd.hash(admin_password),
                    "platform_admin",
                ),
            )

    conn.commit()
    conn.close()


init()


# ---------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------
class Login(BaseModel):
    username: str
    password: str


class Sacco(BaseModel):
    name: str
    registration_no: Optional[str] = None
    phone: Optional[str] = None


class Branch(BaseModel):
    sacco_id: int
    name: str
    location: Optional[str] = None


class Terminus(BaseModel):
    sacco_id: int
    branch_id: Optional[int] = None
    name: str
    location: Optional[str] = None


class Route(BaseModel):
    sacco_id: int
    origin: str
    destination: str
    fare: float = 0


class UserIn(BaseModel):
    username: str
    full_name: str
    password: str = Field(min_length=10)
    role: str
    sacco_id: Optional[int] = None
    branch_id: Optional[int] = None


class Vehicle(BaseModel):
    sacco_id: int
    branch_id: Optional[int] = None
    registration: str
    driver_name: Optional[str] = None


class Ticket(BaseModel):
    sacco_id: int
    terminus_id: Optional[int] = None
    route_id: Optional[int] = None
    passenger_name: str
    phone: str
    passengers: int = Field(ge=1, le=20)


class Dispatch(BaseModel):
    vehicle_id: int


# ---------------------------------------------------------------------
# Helpers and authentication
# ---------------------------------------------------------------------
def rowdict(row):
    return dict(row) if row else None


def auth(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in required")

    try:
        payload = jwt.decode(
            authorization[7:],
            SECRET,
            algorithms=[ALGO],
        )
        conn = db()
        user = conn.execute(
            "SELECT * FROM users WHERE id=?",
            (payload["uid"],),
        ).fetchone()
        conn.close()
    except Exception:
        user = None

    if not user:
        raise HTTPException(401, "Invalid or expired session")

    return rowdict(user)


def allowed(user, roles=None):
    if roles and user["role"] not in roles:
        raise HTTPException(403, "Insufficient permissions")
    return user


def check_sacco_access(user, sacco_id):
    if user["role"] != "platform_admin" and user["sacco_id"] != sacco_id:
        raise HTTPException(403, "You cannot access another SACCO")


def complete_ticket_record(ticket_id, user):
    conn = db()
    ticket = conn.execute(
        "SELECT * FROM tickets WHERE id=?",
        (ticket_id,),
    ).fetchone()

    if not ticket or (
        user["role"] != "platform_admin"
        and ticket["sacco_id"] != user["sacco_id"]
    ):
        conn.close()
        raise HTTPException(404, "Active trip not found")

    if ticket["status"] != "Dispatched":
        conn.close()
        raise HTTPException(400, "Trip is not active")

    conn.execute(
        "UPDATE tickets SET status='Completed' WHERE id=?",
        (ticket_id,),
    )
    if ticket["vehicle_id"] is not None:
        conn.execute(
            """
            UPDATE vehicles
            SET status='Available'
            WHERE id=? AND sacco_id=?
            """,
            (ticket["vehicle_id"], ticket["sacco_id"]),
        )

    conn.commit()
    conn.close()
    return {"ok": True, "message": "Trip completed successfully"}


# ---------------------------------------------------------------------
# Health and login
# ---------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "service": "Biznest iQueue API",
        "version": "2.2.0",
        "status": "ok",
    }


@app.post("/auth/login")
def login(x: Login):
    conn = db()
    user = conn.execute(
        "SELECT * FROM users WHERE username=?",
        (x.username,),
    ).fetchone()
    conn.close()

    if not user or not pwd.verify(x.password, user["password_hash"]):
        raise HTTPException(401, "Incorrect username or password")

    token = jwt.encode(
        {
            "uid": user["id"],
            "exp": datetime.now(timezone.utc) + timedelta(hours=10),
        },
        SECRET,
        algorithm=ALGO,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "role": user["role"],
            "sacco_id": user["sacco_id"],
        },
    }


# ---------------------------------------------------------------------
# Public passenger lookups and ticket registration
# ---------------------------------------------------------------------
@app.get("/public/saccos")
def public_saccos():
    conn = db()
    rows = [
        rowdict(row)
        for row in conn.execute("SELECT id, name FROM saccos ORDER BY name")
    ]
    conn.close()
    return rows


@app.get("/public/termini")
def public_termini(sacco_id: int):
    conn = db()
    rows = [
        rowdict(row)
        for row in conn.execute(
            "SELECT id, name FROM termini WHERE sacco_id=? ORDER BY name",
            (sacco_id,),
        )
    ]
    conn.close()
    return rows


@app.get("/public/routes")
def public_routes(sacco_id: int):
    conn = db()
    rows = [
        rowdict(row)
        for row in conn.execute(
            """
            SELECT id, origin, destination, fare
            FROM routes
            WHERE sacco_id=?
            ORDER BY origin, destination
            """,
            (sacco_id,),
        )
    ]
    conn.close()
    return rows


@app.post("/tickets")
def create_ticket(x: Ticket):
    conn = db()

    if not conn.execute(
        "SELECT 1 FROM saccos WHERE id=?",
        (x.sacco_id,),
    ).fetchone():
        conn.close()
        raise HTTPException(400, "Unknown SACCO")

    if x.route_id and not conn.execute(
        "SELECT 1 FROM routes WHERE id=? AND sacco_id=?",
        (x.route_id, x.sacco_id),
    ).fetchone():
        conn.close()
        raise HTTPException(400, "Route does not belong to selected SACCO")

    if x.terminus_id and not conn.execute(
        "SELECT 1 FROM termini WHERE id=? AND sacco_id=?",
        (x.terminus_id, x.sacco_id),
    ).fetchone():
        conn.close()
        raise HTTPException(400, "Terminus does not belong to selected SACCO")

    sequence = conn.execute(
        "SELECT COUNT(*) FROM tickets"
    ).fetchone()[0] + 1
    ticket_number = f"IQ-{sequence:06d}"
    now = datetime.now(timezone.utc).isoformat()

    cursor = conn.execute(
        """
        INSERT INTO tickets
        (ticket_no, sacco_id, terminus_id, route_id, passenger_name,
         phone, passengers, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ticket_number,
            x.sacco_id,
            x.terminus_id,
            x.route_id,
            x.passenger_name.strip(),
            x.phone.strip(),
            x.passengers,
            now,
        ),
    )
    ticket_id = cursor.lastrowid

    position = conn.execute(
        """
        SELECT COUNT(*) FROM tickets
        WHERE sacco_id=? AND status='Waiting' AND id<=?
        """,
        (x.sacco_id, ticket_id),
    ).fetchone()[0]

    conn.commit()
    conn.close()

    return {
        "id": ticket_id,
        "ticket_no": ticket_number,
        "status": "Waiting",
        "position": position,
    }


@app.get("/tickets/{tid}")
def ticket_status(tid: int):
    conn = db()
    ticket = conn.execute(
        "SELECT * FROM tickets WHERE id=?",
        (tid,),
    ).fetchone()

    if not ticket:
        conn.close()
        raise HTTPException(404, "Ticket not found")

    position = None
    if ticket["status"] == "Waiting":
        position = conn.execute(
            """
            SELECT COUNT(*) FROM tickets
            WHERE sacco_id=? AND status='Waiting' AND id<=?
            """,
            (ticket["sacco_id"], tid),
        ).fetchone()[0]

    result = {**rowdict(ticket), "position": position}
    conn.close()
    return result


# ---------------------------------------------------------------------
# Queue and dispatch
# ---------------------------------------------------------------------
@app.get("/queues")
def queues(user=Depends(auth)):
    conn = db()
    sql = """
        SELECT t.*, r.origin, r.destination
        FROM tickets t
        LEFT JOIN routes r ON r.id=t.route_id
        WHERE t.status='Waiting'
    """
    args = []

    if user["role"] != "platform_admin":
        sql += " AND t.sacco_id=?"
        args.append(user["sacco_id"])

    sql += " ORDER BY t.created_at, t.id"
    rows = [rowdict(row) for row in conn.execute(sql, args)]

    for position, row in enumerate(rows, 1):
        row["position"] = position

    conn.close()
    return rows


@app.post("/tickets/{tid}/dispatch")
def dispatch(tid: int, x: Dispatch, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin", "dispatcher"])
    conn = db()

    ticket = conn.execute(
        "SELECT * FROM tickets WHERE id=?",
        (tid,),
    ).fetchone()
    vehicle = conn.execute(
        "SELECT * FROM vehicles WHERE id=?",
        (x.vehicle_id,),
    ).fetchone()

    if not ticket or (
        user["role"] != "platform_admin"
        and ticket["sacco_id"] != user["sacco_id"]
    ):
        conn.close()
        raise HTTPException(404, "Ticket not found")

    if (
        not vehicle
        or vehicle["sacco_id"] != ticket["sacco_id"]
        or vehicle["status"] != "Available"
    ):
        conn.close()
        raise HTTPException(400, "Vehicle is not available for this SACCO")

    if ticket["status"] != "Waiting":
        conn.close()
        raise HTTPException(400, "Ticket is not waiting in the queue")

    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE tickets
        SET status='Dispatched', vehicle_id=?, dispatched_at=?
        WHERE id=?
        """,
        (vehicle["id"], now, tid),
    )
    conn.execute(
        "UPDATE vehicles SET status='On Trip' WHERE id=?",
        (vehicle["id"],),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "ticket_id": tid}


@app.post("/tickets/{tid}/complete")
def complete_trip(tid: int, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin", "dispatcher"])
    return complete_ticket_record(tid, user)


@app.get("/trips/active")
def active_trips(user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin", "dispatcher"])
    conn = db()

    sql = """
        SELECT id, ticket_no, passenger_name, vehicle_id, sacco_id
        FROM tickets
        WHERE status='Dispatched'
    """
    args = []

    if user["role"] != "platform_admin":
        sql += " AND sacco_id=?"
        args.append(user["sacco_id"])

    rows = [rowdict(row) for row in conn.execute(sql, args)]
    conn.close()
    return rows


# Keep this second URL for compatibility with a frontend that calls it.
@app.post("/trips/{ticket_id}/complete")
def finish_trip(ticket_id: int, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin", "dispatcher"])
    return complete_ticket_record(ticket_id, user)


# ---------------------------------------------------------------------
# SACCOs, branches, termini and routes
# ---------------------------------------------------------------------
@app.get("/saccos")
def list_saccos(user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])
    conn = db()
    sql = "SELECT * FROM saccos"
    args = []

    if user["role"] != "platform_admin":
        sql += " WHERE id=?"
        args = [user["sacco_id"]]

    rows = [rowdict(row) for row in conn.execute(sql, args)]
    conn.close()
    return rows


@app.post("/saccos")
def add_sacco(x: Sacco, user=Depends(auth)):
    allowed(user, ["platform_admin"])
    conn = db()
    cursor = conn.execute(
        """
        INSERT INTO saccos(name, registration_no, phone)
        VALUES (?, ?, ?)
        """,
        (x.name, x.registration_no, x.phone),
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return {"id": new_id}


@app.post("/branches")
def add_branch(x: Branch, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])
    check_sacco_access(user, x.sacco_id)
    conn = db()
    cursor = conn.execute(
        "INSERT INTO branches(sacco_id, name, location) VALUES (?, ?, ?)",
        (x.sacco_id, x.name, x.location),
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return {"id": new_id}


@app.post("/termini")
def add_terminus(x: Terminus, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])
    check_sacco_access(user, x.sacco_id)
    conn = db()
    cursor = conn.execute(
        """
        INSERT INTO termini(sacco_id, branch_id, name, location)
        VALUES (?, ?, ?, ?)
        """,
        (x.sacco_id, x.branch_id, x.name, x.location),
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return {"id": new_id}


@app.post("/routes")
def add_route(x: Route, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])
    check_sacco_access(user, x.sacco_id)
    conn = db()
    cursor = conn.execute(
        """
        INSERT INTO routes(sacco_id, origin, destination, fare)
        VALUES (?, ?, ?, ?)
        """,
        (x.sacco_id, x.origin, x.destination, x.fare),
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return {"id": new_id}


# ---------------------------------------------------------------------
# Staff accounts
# ---------------------------------------------------------------------
@app.post("/users")
def add_user(x: UserIn, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])

    if x.role not in ["platform_admin", "sacco_admin", "dispatcher", "driver"]:
        raise HTTPException(400, "Invalid role")

    if user["role"] == "sacco_admin":
        if x.sacco_id != user["sacco_id"] or x.role == "platform_admin":
            raise HTTPException(
                403,
                "Cannot create accounts outside your SACCO",
            )

    if x.role == "platform_admin" and user["role"] != "platform_admin":
        raise HTTPException(403, "Only platform administrators can create platform administrators")

    conn = db()
    try:
        cursor = conn.execute(
            """
            INSERT INTO users
            (username, full_name, password_hash, role, sacco_id, branch_id)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                x.username,
                x.full_name,
                pwd.hash(x.password),
                x.role,
                x.sacco_id,
                x.branch_id,
            ),
        )
        conn.commit()
        new_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(409, "Username already exists")

    conn.close()
    return {"id": new_id, "username": x.username}


@app.get("/users")
def list_users(user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])
    conn = db()
    sql = """
        SELECT id, username, full_name, role, sacco_id, branch_id
        FROM users
    """
    args = []

    if user["role"] != "platform_admin":
        sql += " WHERE sacco_id=?"
        args = [user["sacco_id"]]

    rows = [rowdict(row) for row in conn.execute(sql, args)]
    conn.close()
    return rows


# ---------------------------------------------------------------------
# Vehicles
# ---------------------------------------------------------------------
@app.post("/vehicles")
def add_vehicle(x: Vehicle, user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin"])
    check_sacco_access(user, x.sacco_id)

    conn = db()
    try:
        cursor = conn.execute(
            """
            INSERT INTO vehicles(sacco_id, branch_id, registration, driver_name)
            VALUES (?, ?, ?, ?)
            """,
            (
                x.sacco_id,
                x.branch_id,
                x.registration.strip().upper(),
                x.driver_name,
            ),
        )
        conn.commit()
        new_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(409, "Vehicle registration already exists")

    conn.close()
    return {"id": new_id, "registration": x.registration.strip().upper()}


@app.get("/vehicles")
def list_vehicles(user=Depends(auth)):
    allowed(user, ["platform_admin", "sacco_admin", "dispatcher", "driver"])
    conn = db()
    sql = "SELECT * FROM vehicles"
    args = []

    if user["role"] != "platform_admin":
        sql += " WHERE sacco_id=?"
        args = [user["sacco_id"]]

    rows = [rowdict(row) for row in conn.execute(sql, args)]
    conn.close()
    return rows


# ---------------------------------------------------------------------
# Reports and home page
# ---------------------------------------------------------------------
@app.get("/reports/summary")
def report(user=Depends(auth)):
    conn = db()
    sql = """
        SELECT status, COUNT(*) AS count,
               COALESCE(SUM(passengers), 0) AS passengers
        FROM tickets
    """
    args = []

    if user["role"] != "platform_admin":
        sql += " WHERE sacco_id=?"
        args = [user["sacco_id"]]

    sql += " GROUP BY status"
    rows = [rowdict(row) for row in conn.execute(sql, args)]
    conn.close()

    return {
        "tickets_by_status": rows,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/")
def home():
    return FileResponse("index.html")
