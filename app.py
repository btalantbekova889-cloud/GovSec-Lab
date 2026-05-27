import os
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "govsec_lab.sqlite3")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")


def create_app():
    app = Flask(__name__)

    # Dev-only secret key (stored in plaintext in the code).
    # NOTE: For a real app, never do this.
    app.config["SECRET_KEY"] = "dev-secret-change-me"
    app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    def get_db_connection():
        conn = sqlite3.connect(app.config.get("DATABASE_PATH", DATABASE_PATH))
        conn.row_factory = sqlite3.Row
        return conn

    def init_db():
        conn = get_db_connection()
        cur = conn.cursor()

        # Users: passwords are stored in plaintext (intentional vulnerability).
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id INTEGER NOT NULL,
                author_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id INTEGER NOT NULL,
                uploaded_by INTEGER NOT NULL,
                filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                content_type TEXT,
                size_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        # Seed data + test accounts.
        cur.execute("SELECT COUNT(*) AS c FROM users")
        count = cur.fetchone()["c"]
        if count == 0:
            now = datetime.utcnow().isoformat()
            users = [
                ("admin", "admin123", "admin"),
                ("officer", "officer123", "officer"),
                ("user", "user123", "user"),
            ]
            cur.executemany(
                "INSERT INTO users (username, password, role, created_at) VALUES (?,?,?,?)",
                [(u, p, r, now) for (u, p, r) in users],
            )

            # A couple of sample documents.
            # Intentionally keep content as plain text/HTML so Stored XSS is demonstrated via comments.
            # NOTE: Document content is rendered with auto-escaping (safer), while comments are rendered unsafely.
            cur.execute(
                "SELECT id FROM users WHERE username = ?",
                ("admin",),
            )
            admin_id = cur.fetchone()["id"]
            docs = [
                (
                    "План учений (черновик)",
                    "Это учебный документ ведомства. Используйте поиск и переходите по ID.",
                    admin_id,
                ),
                (
                    "Инструкции по доступу",
                    "Роли: user, officer, admin. В уязвимой версии доступ проверяется неправильно.",
                    admin_id,
                ),
                (
                    "Регламент хранения",
                    "Демо-документ. Комментарии уязвимы к Stored XSS.",
                    admin_id,
                ),
            ]
            cur.executemany(
                "INSERT INTO documents (title, content, created_by, created_at) VALUES (?,?,?,?)",
                [(t, c, created_by, now) for (t, c, created_by) in docs],
            )

        conn.commit()
        conn.close()

    init_db()

    def login_required(view_fn):
        @wraps(view_fn)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view_fn(*args, **kwargs)

        return wrapper

    def admin_broken_authorization(view_fn):
        @wraps(view_fn)
        def wrapper(*args, **kwargs):
            # Vulnerability: broken authorization
            # Any authenticated user can access the admin panel (role is NOT checked).
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view_fn(*args, **kwargs)

        return wrapper

    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("documents"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("register.html")

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        # Vulnerability: plaintext passwords + trust client-provided role.
        role = (request.form.get("role") or "user").strip()

        if not username or not password:
            flash("Заполните username и password.")
            return redirect(url_for("register"))

        conn = get_db_connection()
        cur = conn.cursor()
        now = datetime.utcnow().isoformat()

        try:
            # Vulnerability: plaintext passwords (no hashing).
            # Vulnerability: allow user to select admin/officer role on registration.
            cur.execute(
                "INSERT INTO users (username, password, role, created_at) VALUES (?,?,?,?)",
                (username, password, role, now),
            )
            conn.commit()
            flash("Регистрация успешна. Войдите в систему.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Пользователь с таким username уже существует.")
            return redirect(url_for("register"))
        finally:
            conn.close()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        conn = get_db_connection()
        cur = conn.cursor()

        # Vulnerability: SQL Injection in login query (string interpolation).
        # Example payload idea: ' OR 1=1 -- (works depending on quoting/DB behavior).
        sql = (
            "SELECT id, username, password, role FROM users "
            "WHERE username = '%s' LIMIT 1" % username
        )
        cur.execute(sql)
        row = cur.fetchone()

        if row and row["password"] == password:
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            flash("Успешный вход.")
            return redirect(url_for("documents"))

        flash("Неверный username или password.")
        return redirect(url_for("login"))

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Вы вышли.")
        return redirect(url_for("login"))

    @app.route("/account")
    @login_required
    def account():
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (session["user_id"],),
        )
        user = cur.fetchone()

        cur.execute(
            """
            SELECT c.id, c.content, c.created_at, d.title
            FROM comments c
            JOIN documents d ON d.id = c.document_id
            WHERE c.author_id = ?
            ORDER BY c.created_at DESC
            """,
            (session["user_id"],),
        )
        my_comments = cur.fetchall()
        conn.close()

        return render_template("account.html", user=user, my_comments=my_comments)

    @app.route("/documents")
    @login_required
    def documents():
        q = request.args.get("q", "")

        conn = get_db_connection()
        cur = conn.cursor()

        # Vulnerability: SQL Injection in search (unparameterized string concatenation).
        # Try: q=%' OR 1=1 --%
        sql = (
            "SELECT id, title, created_at, created_by FROM documents "
            "WHERE title LIKE '%%" + q + "%%' OR content LIKE '%%" + q + "%%' "
            "ORDER BY created_at DESC"
        )
        cur.execute(sql)
        docs = cur.fetchall()
        conn.close()

        return render_template("documents.html", docs=docs, q=q)

    @app.route("/document/<document_id>")
    @login_required
    def document_detail(document_id):
        conn = get_db_connection()
        cur = conn.cursor()

        # Vulnerability: SQL Injection by using user-controlled path part directly.
        # document_id is intentionally NOT validated as integer.
        sql = (
            "SELECT id, title, content, created_by, created_at "
            "FROM documents WHERE id = %s" % document_id
        )
        cur.execute(sql)
        doc = cur.fetchone()
        if not doc:
            conn.close()
            flash("Документ не найден.")
            return redirect(url_for("documents"))

        # Vulnerability: IDOR (Insecure Direct Object Reference)
        # We do NOT check whether the current user is allowed to view this document.

        cur.execute(
            """
            SELECT u.username, c.content, c.created_at
            FROM comments c
            JOIN users u ON u.id = c.author_id
            WHERE c.document_id = ?
            ORDER BY c.created_at ASC
            """,
            (doc["id"],),
        )
        comments = cur.fetchall()

        cur.execute(
            """
            SELECT filename, uploaded_by, content_type, size_bytes, created_at
            FROM attachments
            WHERE document_id = ?
            ORDER BY created_at DESC
            """,
            (doc["id"],),
        )
        attachments = cur.fetchall()

        conn.close()
        return render_template(
            "document.html",
            doc=doc,
            comments=comments,
            attachments=attachments,
        )

    @app.route("/document/<document_id>/comment", methods=["POST"])
    @login_required
    def add_comment(document_id):
        conn = get_db_connection()
        cur = conn.cursor()

        content = request.form.get("content") or ""

        # Stored XSS:
        # We store comment content without sanitization and then render it unsafely in the template.
        cur.execute(
            "INSERT INTO comments (document_id, author_id, content, created_at) VALUES (?,?,?,?)",
            (document_id, session["user_id"], content, datetime.utcnow().isoformat()),
        )
        conn.commit()
        conn.close()

        flash("Комментарий добавлен.")
        return redirect(url_for("document_detail", document_id=document_id))

    @app.route("/document/<document_id>/upload", methods=["POST"])
    @login_required
    def upload_attachment(document_id):
        conn = get_db_connection()
        cur = conn.cursor()

        # Vulnerability: unsafe file upload (no validation of extension/content/type).
        # Vulnerability: path traversal via unsanitized filename (e.g., using ".." or backslashes).
        f = request.files.get("file")
        if not f or not f.filename:
            flash("Выберите файл для загрузки.")
            return redirect(url_for("document_detail", document_id=document_id))

        original_filename = f.filename  # intentionally UNSAFE: not secure_filename()
        target_path = os.path.join(app.config["UPLOAD_FOLDER"], original_filename)

        # Ensure parent directories exist (makes traversal easier in this lab).
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        size_bytes = 0
        with open(target_path, "wb") as out:
            data = f.stream.read()
            size_bytes = len(data)
            out.write(data)

        cur.execute(
            """
            INSERT INTO attachments (document_id, uploaded_by, filename, stored_path, content_type, size_bytes, created_at)
            VALUES (?,?,?,?,?,?,?)
            """,
            (
                document_id,
                session["user_id"],
                original_filename,
                target_path,
                f.mimetype,
                size_bytes,
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        conn.close()

        flash("Файл загружен (учебно-уязвимая загрузка).")
        return redirect(url_for("document_detail", document_id=document_id))

    @app.route("/uploads/<path:filename>")
    @login_required
    def uploaded_file(filename):
        # This endpoint is provided for demo convenience.
        # Note: With a strict send_from_directory usage it may still mitigate traversal,
        # but the upload itself is intentionally unsafe.
        return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=True)

    @app.route("/admin", methods=["GET", "POST"])
    @login_required
    @admin_broken_authorization
    def admin_panel():
        conn = get_db_connection()
        cur = conn.cursor()

        # Vulnerability: broken authorization on the whole admin panel.
        # Any user can access and perform admin-like actions.

        users = cur.execute("SELECT id, username, role, created_at FROM users ORDER BY id ASC").fetchall()
        documents = cur.execute(
            "SELECT id, title, created_by, created_at FROM documents ORDER BY created_at DESC"
        ).fetchall()

        if request.method == "POST":
            action = request.form.get("action") or ""
            if action == "set_role":
                # Vulnerability: broken authorization + privilege escalation.
                # No checks that the requester has admin/officer role.
                target_user_id = request.form.get("target_user_id") or ""
                new_role = request.form.get("new_role") or "user"

                cur.execute(
                    "UPDATE users SET role = ? WHERE id = ?",
                    (new_role, target_user_id),
                )
                conn.commit()
                flash("Роль пользователя изменена (учебно-уязвимо).")

            elif action == "create_document":
                # Vulnerability: SQL Injection in admin document creation.
                # Use f-string style query with raw user input.
                title = request.form.get("title") or ""
                content = request.form.get("content") or ""

                sql = (
                    "INSERT INTO documents (title, content, created_by, created_at) VALUES ("
                    "'%s','%s',%s,'%s')"
                    % (title, content, session["user_id"], datetime.utcnow().isoformat())
                )
                cur.execute(sql)
                conn.commit()
                flash("Документ создан (учебно-уязвимо).")

            elif action == "delete_document":
                # Vulnerability: broken authorization (again) + SQL injection in delete.
                target_doc_id = request.form.get("target_doc_id") or ""
                sql = "DELETE FROM documents WHERE id = %s" % target_doc_id
                cur.execute(sql)
                conn.commit()
                flash("Документ удален (учебно-уязвимо).")

            return redirect(url_for("admin_panel"))

        conn.close()
        return render_template("admin.html", users=users, documents=documents)

    return app


app = create_app()

if __name__ == "__main__":
    # debug=True is convenient for the lab; do not use in production.
    app.run(host="127.0.0.1", port=5000, debug=True)

