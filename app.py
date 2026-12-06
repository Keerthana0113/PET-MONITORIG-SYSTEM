import os, sqlite3, secrets, io
from datetime import date, datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "development-only-change-before-deployment")
DB_PATH = os.path.join(os.path.dirname(__file__), "save_pet.db")

def connect():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
          phone TEXT NOT NULL, password_hash TEXT NOT NULL, recovery_hash TEXT,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS admins(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, active INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS pets(
          id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL,
          name TEXT NOT NULL, photo_url TEXT DEFAULT '', species TEXT DEFAULT 'Dog',
          breed TEXT DEFAULT '', dob TEXT DEFAULT '', age_label TEXT DEFAULT '',
          gender TEXT DEFAULT '', weight TEXT DEFAULT '', previous_owner TEXT DEFAULT '',
          medical_notes TEXT DEFAULT '', qr_token TEXT UNIQUE NOT NULL,
          latitude TEXT DEFAULT '', longitude TEXT DEFAULT '', location_updated TEXT DEFAULT '',
          FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS vaccinations(
          id INTEGER PRIMARY KEY AUTOINCREMENT, pet_id INTEGER NOT NULL, owner_id INTEGER NOT NULL,
          vaccine TEXT NOT NULL, given_date TEXT DEFAULT '', due_date TEXT NOT NULL, notes TEXT DEFAULT '',
          FOREIGN KEY(pet_id) REFERENCES pets(id) ON DELETE CASCADE,
          FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS messages(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL,
          message TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """)
        # Upgrade databases made by earlier SAVE PET ZIPs without deleting existing data.
        cols = [r["name"] for r in c.execute("PRAGMA table_info(pets)").fetchall()]
        if "dob" not in cols: c.execute("ALTER TABLE pets ADD COLUMN dob TEXT DEFAULT ''")
        if "age_label" not in cols: c.execute("ALTER TABLE pets ADD COLUMN age_label TEXT DEFAULT ''")
        ucols = [r["name"] for r in c.execute("PRAGMA table_info(users)").fetchall()]
        if "password_hash" not in ucols:
            c.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
            if "password" in ucols:
                c.execute("UPDATE users SET password_hash=password WHERE password_hash IS NULL")
        if "recovery_hash" not in ucols: c.execute("ALTER TABLE users ADD COLUMN recovery_hash TEXT")
        if "recovery_code_hash" in ucols:
            c.execute("UPDATE users SET recovery_hash=COALESCE(recovery_hash,recovery_code_hash)")
init_db()

def signed_in(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("role"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def owner_only(fn):
    @wraps(fn)
    @signed_in
    def wrapper(*args, **kwargs):
        if session.get("role") != "owner": abort(403)
        return fn(*args, **kwargs)
    return wrapper

def admin_only(fn):
    @wraps(fn)
    @signed_in
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin": abort(403)
        return fn(*args, **kwargs)
    return wrapper

def owner_pet(pid):
    if session.get("role") == "admin":
        with connect() as c: p = c.execute("SELECT * FROM pets WHERE id=?", (pid,)).fetchone()
    else:
        with connect() as c: p = c.execute("SELECT * FROM pets WHERE id=? AND owner_id=?", (pid, session.get("user_id"))).fetchone()
    if not p: abort(404)
    return p

def years_old(dob):
    if not dob: return ""
    try:
        born = date.fromisoformat(dob); today = date.today()
        years = today.year-born.year-((today.month,today.day)<(born.month,born.day))
        months = (today.year-born.year)*12+today.month-born.month
        if today.day < born.day: months -= 1
        if years >= 1: return f"{years} year(s)"
        return f"{max(0,months)} month(s)"
    except ValueError: return ""

@app.context_processor
def shared():
    return {"role":session.get("role"), "account_name":session.get("account_name"),
            "contact_phone":os.environ.get("SAVE_PET_CONTACT_PHONE",""),
            "current_year":date.today().year, "today":date.today().isoformat()}

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method=="POST":
        f=request.form; name=f.get("name","").strip(); email=f.get("email","").strip().lower()
        phone=f.get("phone","").strip(); password=f.get("password","")
        if not all([name,email,phone,password]): flash("Please complete all fields.","error")
        elif len(password)<6: flash("Password must contain at least 6 characters.","error")
        else:
            recovery=secrets.token_hex(4).upper()
            try:
                with connect() as c:
                    usercols = [r["name"] for r in c.execute("PRAGMA table_info(users)").fetchall()]
                    if "password" in usercols:
                        c.execute("INSERT INTO users(name,email,phone,password,password_hash,recovery_hash) VALUES(?,?,?,?,?,?)",
                                  (name,email,phone,generate_password_hash(password),generate_password_hash(password),generate_password_hash(recovery)))
                    else:
                        c.execute("INSERT INTO users(name,email,phone,password_hash,recovery_hash) VALUES(?,?,?,?,?)",
                                  (name,email,phone,generate_password_hash(password),generate_password_hash(recovery)))
                session["recovery_once"]=recovery; session["recovery_email"]=email
                return redirect(url_for("show_recovery"))
            except sqlite3.IntegrityError: flash("This email is already registered.","error")
    return render_template("auth.html", mode="register")

@app.route("/login")
def login():
    # Backward-compatible entry point: send visitors to the login chooser.
    return render_template("login_choice.html")

@app.route("/owner-login", methods=["GET", "POST"])
def owner_login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with connect() as c:
            user = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.update(role="owner", user_id=user["id"], account_name=user["name"])
            flash("Welcome back! You are signed in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid owner email or password.", "error")
    return render_template("auth.html", mode="owner_login")

@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        with connect() as c:
            admin = c.execute("SELECT * FROM admins WHERE username=? AND active=1", (username,)).fetchone()
        if admin and check_password_hash(admin["password_hash"], password):
            session.clear()
            session.update(role="admin", admin_id=admin["id"], account_name=admin["name"])
            flash("Administrator login successful.", "success")
            return redirect(url_for("admin_dashboard"))
        flash("Invalid administrator username or password.", "error")
    return render_template("auth.html", mode="admin_login")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("home"))

@app.route("/recovery-code")
def show_recovery():
    code=session.pop("recovery_once",None); email=session.pop("recovery_email",None)
    if not code: return redirect(url_for("login"))
    return render_template("recovery_code.html",code=code,email=email)

@app.route("/forgot-password",methods=["GET","POST"])
def forgot_password():
    if request.method=="POST":
        email=request.form.get("email","").strip().lower()
        code=request.form.get("recovery_code","").strip().replace("-","").upper()
        newpass=request.form.get("new_password","")
        with connect() as c:
            u=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
            valid=bool(u and u["recovery_hash"] and check_password_hash(u["recovery_hash"],code))
            if valid and len(newpass)>=6:
                fresh=secrets.token_hex(4).upper()
                c.execute("UPDATE users SET password_hash=?,recovery_hash=? WHERE id=?",
                          (generate_password_hash(newpass),generate_password_hash(fresh),u["id"]))
                session["recovery_once"]=fresh; session["recovery_email"]=email
                flash("Password reset. Save your new recovery code.","success")
                return redirect(url_for("show_recovery"))
        flash("Email or recovery code is incorrect, or the new password is too short.","error")
    return render_template("forgot_password.html")

@app.route("/dashboard")
@owner_only
def dashboard():
    with connect() as c:
        pets=c.execute("SELECT * FROM pets WHERE owner_id=? ORDER BY id DESC",(session["user_id"],)).fetchall()
        due=c.execute("""SELECT v.*,p.name pet_name FROM vaccinations v JOIN pets p ON p.id=v.pet_id
          WHERE v.owner_id=? AND v.due_date<=date('now','+30 day') ORDER BY v.due_date""",(session["user_id"],)).fetchall()
    return render_template("dashboard.html",pets=pets,due=due,admin_view=False)

@app.route("/pets/add",methods=["GET","POST"])
@owner_only
def add_pet():
    if request.method=="POST":
        f=request.form
        if not f.get("name","").strip(): flash("Pet name is required.","error")
        else:
            with connect() as c:
                c.execute("""INSERT INTO pets(owner_id,name,photo_url,species,breed,dob,age_label,gender,weight,
                  previous_owner,medical_notes,qr_token) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (session["user_id"],f["name"].strip(),f.get("photo_url",""),f.get("species","Dog"),f.get("breed",""),
                   f.get("dob",""),"",f.get("gender",""),f.get("weight",""),f.get("previous_owner",""),
                   f.get("medical_notes",""),secrets.token_urlsafe(20)))
                pid=c.execute("SELECT last_insert_rowid()").fetchone()[0]
            flash("Pet profile added.","success"); return redirect(url_for("pet_detail",pid=pid))
    return render_template("pet_form.html",pet=None)

@app.route("/pets/<int:pid>")
@signed_in
def pet_detail(pid):
    pet=owner_pet(pid)
    with connect() as c:
        vaccines=c.execute("SELECT * FROM vaccinations WHERE pet_id=? ORDER BY due_date",(pid,)).fetchall()
        owner=c.execute("SELECT name,phone,email FROM users WHERE id=?",(pet["owner_id"],)).fetchone()
    return render_template("pet_detail.html",pet=pet,vaccines=vaccines,owner=owner,age=years_old(pet["dob"]))


@app.route("/pets/<int:pid>/qr.png")
@signed_in
def pet_qr_image(pid):
    # Only the pet's owner or an administrator can download its QR image.
    pet = owner_pet(pid)
    import qrcode
    public_url = url_for("public_pet", token=pet["qr_token"], _external=True)
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=4
    )
    qr.add_data(public_url)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    output = io.BytesIO()
    image.save(output, format="PNG")
    output.seek(0)
    return send_file(
        output,
        mimetype="image/png",
        as_attachment=request.args.get("download") == "1",
        download_name=f"SAVE_PET_{pet['id']}_QR.png"
    )

@app.route("/pets/<int:pid>/edit",methods=["GET","POST"])
@signed_in
def edit_pet(pid):
    pet=owner_pet(pid)
    if session["role"]=="owner" and pet["owner_id"]!=session["user_id"]: abort(403)
    if request.method=="POST":
        f=request.form
        with connect() as c:
            c.execute("""UPDATE pets SET name=?,photo_url=?,species=?,breed=?,dob=?,gender=?,weight=?,
              previous_owner=?,medical_notes=? WHERE id=?""",
              (f["name"],f.get("photo_url",""),f.get("species","Dog"),f.get("breed",""),f.get("dob",""),
               f.get("gender",""),f.get("weight",""),f.get("previous_owner",""),f.get("medical_notes",""),pid))
        flash("Pet details updated.","success"); return redirect(url_for("pet_detail",pid=pid))
    return render_template("pet_form.html",pet=pet)

@app.route("/pets/<int:pid>/delete",methods=["POST"])
@signed_in
def delete_pet(pid):
    pet=owner_pet(pid)
    if session["role"]=="owner" and pet["owner_id"]!=session["user_id"]: abort(403)
    with connect() as c: c.execute("DELETE FROM pets WHERE id=?",(pid,))
    flash("Pet profile deleted.","success")
    return redirect(url_for("admin_dashboard") if session["role"]=="admin" else url_for("dashboard"))

@app.route("/pets/<int:pid>/vaccinations/add",methods=["POST"])
@signed_in
def add_vaccine(pid):
    pet=owner_pet(pid)
    if session["role"]=="owner" and pet["owner_id"]!=session["user_id"]: abort(403)
    f=request.form
    if not f.get("vaccine") or not f.get("due_date"): flash("Vaccine and due date are required.","error")
    else:
        with connect() as c:
            c.execute("INSERT INTO vaccinations(pet_id,owner_id,vaccine,given_date,due_date,notes) VALUES(?,?,?,?,?,?)",
                      (pid,pet["owner_id"],f["vaccine"],f.get("given_date",""),f["due_date"],f.get("notes","")))
        flash("Vaccination record added.","success")
    return redirect(url_for("pet_detail",pid=pid))

@app.route("/vaccinations/<int:vid>/edit", methods=["GET", "POST"])
@signed_in
def edit_vaccine(vid):
    with connect() as c:
        vaccine = c.execute("SELECT * FROM vaccinations WHERE id=?", (vid,)).fetchone()
        if not vaccine:
            abort(404)
        pet = owner_pet(vaccine["pet_id"])
        if session["role"] == "owner" and vaccine["owner_id"] != session["user_id"]:
            abort(403)
        if request.method == "POST":
            f = request.form
            if not f.get("vaccine", "").strip() or not f.get("due_date"):
                flash("Vaccine name and next due date are required.", "error")
            else:
                c.execute("""UPDATE vaccinations SET vaccine=?, given_date=?, due_date=?, notes=?
                             WHERE id=?""",
                          (f["vaccine"].strip(), f.get("given_date", ""),
                           f["due_date"], f.get("notes", ""), vid))
                flash("Vaccination record updated successfully.", "success")
                return redirect(url_for("pet_detail", pid=vaccine["pet_id"]))
    return render_template("vaccine_edit.html", vaccine=vaccine, pet=pet)

@app.route("/vaccinations/<int:vid>/delete",methods=["POST"])
@signed_in
def delete_vaccine(vid):
    with connect() as c:
        v=c.execute("SELECT * FROM vaccinations WHERE id=?",(vid,)).fetchone()
        if not v: abort(404)
        if session["role"]=="owner" and v["owner_id"]!=session["user_id"]: abort(403)
        c.execute("DELETE FROM vaccinations WHERE id=?",(vid,))
    flash("Vaccination record deleted successfully.", "success")
    return redirect(request.referrer or url_for("dashboard"))

@app.route("/pets/<int:pid>/location",methods=["POST"])
@owner_only
def save_location(pid):
    pet=owner_pet(pid); lat=request.form.get("latitude",""); lon=request.form.get("longitude","")
    try:
        if not(-90<=float(lat)<=90 and -180<=float(lon)<=180): raise ValueError()
    except ValueError:
        flash("Invalid GPS coordinates.","error"); return redirect(url_for("pet_detail",pid=pid))
    with connect() as c:
        c.execute("UPDATE pets SET latitude=?,longitude=?,location_updated=? WHERE id=? AND owner_id=?",
                  (lat,lon,datetime.now().strftime("%Y-%m-%d %H:%M"),pid,session["user_id"]))
    flash("Latest shared location saved.","success"); return redirect(url_for("pet_detail",pid=pid))


@app.route("/pets/<int:pid>/transfer", methods=["POST"])
@owner_only
def transfer_pet(pid):
    pet=owner_pet(pid)
    target_email=request.form.get("new_owner_email","").strip().lower()
    with connect() as c:
        target=c.execute("SELECT id FROM users WHERE email=?",(target_email,)).fetchone()
        if not target:
            flash("No registered owner account found for that email.","error")
            return redirect(url_for("pet_detail",pid=pid))
        if target["id"]==session["user_id"]:
            flash("This pet already belongs to your account.","error")
            return redirect(url_for("pet_detail",pid=pid))
        c.execute("UPDATE pets SET owner_id=? WHERE id=? AND owner_id=?",
                  (target["id"],pid,session["user_id"]))
        c.execute("UPDATE vaccinations SET owner_id=? WHERE pet_id=?",
                  (target["id"],pid))
    flash("Pet ownership transferred. The pet is no longer visible in your dashboard.","success")
    return redirect(url_for("dashboard"))

@app.route("/p/<token>")
def public_pet(token):
    with connect() as c:
        pet=c.execute("""SELECT p.*,u.name owner_name,u.phone owner_phone FROM pets p
          JOIN users u ON u.id=p.owner_id WHERE p.qr_token=?""",(token,)).fetchone()
        if not pet:
            abort(404)
        vaccines=c.execute(
            "SELECT vaccine,given_date,due_date,notes FROM vaccinations WHERE pet_id=? ORDER BY due_date",
            (pet["id"],)
        ).fetchall()
    return render_template(
        "public_pet.html", pet=pet, vaccines=vaccines, age=years_old(pet["dob"])
    )

@app.route("/admin")
@admin_only
def admin_dashboard():
    with connect() as c:
        pets=c.execute("""SELECT p.*,u.name owner_name,u.email owner_email,u.phone owner_phone
          FROM pets p JOIN users u ON u.id=p.owner_id ORDER BY p.id DESC""").fetchall()
        owners=c.execute("SELECT id,name,email,phone,created_at FROM users ORDER BY id DESC").fetchall()
        due=c.execute("""SELECT v.*,p.name pet_name,u.name owner_name FROM vaccinations v
          JOIN pets p ON p.id=v.pet_id JOIN users u ON u.id=v.owner_id
          WHERE v.due_date<=date('now','+30 day') ORDER BY v.due_date""").fetchall()
        admins=c.execute("SELECT name,username,active FROM admins ORDER BY id").fetchall()
    return render_template("admin.html",pets=pets,owners=owners,due=due,admins=admins)

@app.route("/admin/owners/<int:uid>")
@admin_only
def admin_owner(uid):
    with connect() as c:
        owner=c.execute("SELECT id,name,email,phone,created_at FROM users WHERE id=?",(uid,)).fetchone()
        if not owner: abort(404)
        pets=c.execute("SELECT * FROM pets WHERE owner_id=?",(uid,)).fetchall()
    return render_template("admin_owner.html",owner=owner,pets=pets)

@app.route("/contact",methods=["GET","POST"])
def contact():
    if request.method=="POST":
        f=request.form
        if all(f.get(k,"").strip() for k in ("name","email","message")):
            with connect() as c:
                c.execute("INSERT INTO messages(name,email,message) VALUES(?,?,?)",
                          (f["name"].strip(),f["email"].strip(),f["message"].strip()))
            flash("Your message has been saved. Thank you!","success")
            return redirect(url_for("contact"))
        flash("Please complete all fields.","error")
    return render_template("contact.html")

@app.route("/admin/messages")
@admin_only
def admin_messages():
    with connect() as c: messages=c.execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    return render_template("messages.html",messages=messages)

@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="You do not have permission to access this information."),403
@app.errorhandler(404)
def not_found(e): return render_template("error.html",code=404,message="The requested page or pet record was not found."),404

if __name__=="__main__":
    app.run(host="0.0.0.0",port=5000,debug=True)
