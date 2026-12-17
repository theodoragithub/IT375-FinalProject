"""
IT375 Final Project - Track B: INTENTIONALLY INSECURE BASELINE
SecureNotes: a tiny notes app with users and an admin.

WARNING: This application contains deliberate security flaws for teaching.
Run it only on your own computer (localhost). Never deploy it or put real data in it.
Your job in Track B: find the problems, fix them, and document what you did.
"""
#deleted hashlib library
import sqlite3
from flask import Flask, request, session, redirect, render_template_string, g
from werkzeug.security import generate_password_hash, check_password_hash
from markupsafe import escape
import os
from cryptography.hazmat.primitives.ciphers.aead import (
AESGCM)
from dotenv import load_dotenv
load_dotenv()

#fixed security key issue by moving to .env 
app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
key = os.environ["FERNET_KEY"].encode()
aesgcm = AESGCM(key)

#added app configs as with week 4
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
app.config["SESSION_COOKIE_SECURE"] = True

DB = "securenotes.db"

def encrypt_ssn(ssn: str) -> bytes:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, ssn.encode(), None)
    return nonce + ciphertext

def decrypt_ssn(ciphertext: bytes) -> str:
    aesgcm = AESGCM(key)
    nonce = ciphertext[:12]
    ciphertext = ciphertext[12:]
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode()

    
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT,
                            role TEXT, ssn TEXT);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT);
        """
    )
    #fixed hash and authentication issue replaced
    #encrypted ssn before and at rest
    admin_ssn = encrypt_ssn("000-00-0001").hex()
    user_ssn = encrypt_ssn("000-00-0002").hex()
    admin_pw = generate_password_hash("admin123")
    regular_pw = generate_password_hash("password1")

    db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
               ("admin", admin_pw, "admin", admin_ssn))
    db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
               ("alice", regular_pw, "user", user_ssn))
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (2, 'Welcome', 'My first note')")
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (1, 'Admin only', 'Backup code: 7731')")
    db.commit()
    db.close()

#i know page is not safe, i will disclose why i didnt change this in the report, removed avaliable pasword
PAGE = """
<!doctype html><title>SecureNotes</title>
<h1>SecureNotes</h1>
<p>{% if session.get('user') %}Logged in as {{ session['user'] }} |
<a href="/notes">My notes</a> | <a href="/search">Search</a> |
{% if session.get('role')=='admin'%}
<a href="/admin">Admin</a> | 
{% endif %}
<a href="/logout">Logout</a>
{% else %}<a href="/login">Login</a> | <a href="/register">Register</a>{% endif %}</p><hr>
{{ body | safe}}
"""


def page(body):
    return render_template_string(PAGE, body=body)


@app.route("/")
def index():
    return page("<p>Welcome to SecureNotes.</p>")


@app.route("/register", methods=["GET", "POST"])
def register():
    
    if request.method == "POST":
        #server side input validation
        u = request.form["username"]
        if not u:
            return page("Please Include a Username")
        
        p = request.form["password"]
        if not p:
            return page("Please Include a Password")
        #changed to user to reset roles back to low level default user
        role = "user"
        encrypted_ssn = encrypt_ssn("000-000-0000").hex()
        #fixed encoding for passwords 
        h = generate_password_hash(p)
        db = get_db()
        #parameterized the queries
        db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
        (u, h, role, encrypted_ssn))
        db.commit()
        return redirect ("/login")
    
    return page('<form method="post">User <input name="username"> Password '
                '<input name="password"> <input type="hidden" name="role" value="user">'
                '<button>Register</button></form>')


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        #server side input validation
        if not u:
            return page("Please Include a Username")
        
        p = request.form["password"]
        if not p:
            return page("Please Include a Password")
        #removed unused library
        db = get_db()
        #removed f string from this select statement and parameterized it
        query = "SELECT * FROM users WHERE username = ?"
        #removed password from console, trying to fix login attempt
        print("LOGIN ATTEMPT:", u,)
        user = db.execute(query, (u,)).fetchone()
        if user and check_password_hash(user["password"], p):
            session["user"] = user["username"]
            session["uid"] = user["id"]
            session["role"] = user["role"]
            return redirect("/notes")  
        #errpr handles pwds
        return page("Login Failed.<br><br>"'<form method="post">User <input name="username"> Password '
            '<input name="password"> <button>Login</button></form>')
    return page('<form method="post">User <input name="username"> Password '
        '<input name="password"> <button>Login</button></form>')
    
           
    


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/notes", methods=["GET", "POST"])
def notes():
    if "uid" not in session:
        return redirect("/login")
    db = get_db()
    if request.method == "POST":
        #server side input validation
        if not request.form["title"]:
            return page("Blank Note Title")
        if not request.form["body"]:
            return page("Blank Note")
        if len(request.form["title"]) > 25:
            return page("Title too long")
        if len(request.form["body"]) > 75:
                return page("Note too long")
        db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                   (session["uid"], request.form["title"], request.form["body"]))
                    
        db.commit()
    rows = db.execute("SELECT * FROM notes WHERE owner_id = ?", (session["uid"],)).fetchall()
    items = "".join(f"<li><a href='/note/{r['id']}'>{escape(r['title'])}</a></li>" for r in rows)
    form = ('<form method="post">Title <input name="title"> Body <input name="body">'
            '<button>Add note</button></form>')
    return page(f"<h2>My notes</h2><ul>{items}</ul>{form}")


@app.route("/note/<int:note_id>")
def note(note_id):
    if "uid" not in session:
        return redirect("/login")
    r = get_db().execute("SELECT * FROM notes WHERE id = ? AND owner_id =?", (note_id, session["uid"])).fetchone()
    # thought i had to remove f-string but actually a false positive, contains escape
    return page(f"<h2>{escape(r['title'])}</h2>"
                f"<p>{escape(r['body'])}</p>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    results = ""
    if len(q)>50:
        return page("Note Title Too Long")
    if q:
        rows = get_db().execute(
            
            #no f string and fixed touple for wildcarding purposes and f string in results
            "SELECT title FROM notes WHERE owner_id = ? AND title LIKE ?", (session["uid"],f"%{q}%", )).fetchall()
        results = "".join(f"<li>{r['title']}</li>" for r in rows)
        if not rows:
            return page("Not Found or Does Not Exist")
        #accidental 2 results return codes
    return page('<form>Search <input name="q"><button>Go</button></form>' + results)

# need to restrict since i noticed in testing that normal users coudld access it and hypothetically see users
@app.route("/admin")
def admin():
    if session.get("role") != "admin":
        #made 404 error
        return "Does Not Exist.", 404
    users = get_db().execute("SELECT * FROM users").fetchall()
    rows = "".join("<tr><td>u['id']</td><td>u['username']</td><td>u['password']</td>"
                   "<td>u['role']</td><td>u['ssn']</td></tr>" for u in users)
    return page("<h2>Admin: all users</h2><table border=1>rows</table>")


if __name__ == "__main__":
    init_db()
    #changed debug to false, semgrep flagged it, as well as changed open port to localhost to prevent
    #others on same ip from access
    app.run(host="localhost", port=5000, debug=False)
