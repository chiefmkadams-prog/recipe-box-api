"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import os
import sqlite3
import jwt
from jwt import InvalidTokenError, ExpiredSignatureError
from datetime import datetime, timedelta

from dotenv import load_dotenv
from flask import Flask, g, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

DATABASE = "recipes.db"


app = Flask(__name__)

app.config["JWT_SECRET"] = os.environ["JWT_SECRET"]

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
def create_recipe():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing or invalid Authorization header"}), 401

    token = auth_header[len("Bearer "):].strip()

    try:
        payload = jwt.decode(
            token,
            app.config["JWT_SECRET"],  # same secret as /login
            algorithms=["HS256"],
        )
    except ExpiredSignatureError:
        return jsonify({"error": "token has expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    # ...rest of your create logic goes here...

    # ✅ Extract the authenticated identity from the token
    user_id = payload.get("sub")

    # (we’re not using user_id in the INSERT yet, just holding it for later lessons)

    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400

    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public)"
            " VALUES (?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    return jsonify(recipe_to_dict(row)), 201

@app.patch("/recipes/<int:recipe_id>")
def update_recipe(recipe_id):
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400
    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400
    values.append(recipe_id)
    db = get_db()
    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
def delete_recipe(recipe_id):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing or invalid Authorization header"}), 401

    token = auth_header[len("Bearer "):].strip()

    try:
        payload = jwt.decode(
            token,
            app.config["JWT_SECRET"],  # same secret as /login
            algorithms=["HS256"],
        )
    except InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    user_id = payload.get("sub")  # we’re not using it for ownership yet

    db = get_db()
    cur = db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    return "", 204

@app.post("/register")
def register():
    data = request.get_json(silent=True)
    print("RAW JSON DATA:", data)  # 👈 add this

    # basic validation: require username, email, password
    if (
        not data
        or not data.get("username")
        or not data.get("email")
        or not data.get("password")
    ):
        return jsonify({"error": "username, email, and password are required"}), 400
    db = get_db()
    password_hash = generate_password_hash(data["password"])

    try:
        cur = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (data["username"], data["email"], password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        # username or email already taken
        return jsonify({"error": "username or email already exists"}), 409

    # fetch the new user to return safe info (no password)
    row = db.execute(
        "SELECT id, username, email FROM users WHERE id = ?", (cur.lastrowid,)
    ).fetchone()

    return (
        jsonify(
            {
                "id": row["id"],
                "username": row["username"],
                "email": row["email"],
            }
        ),
        201,
    )
@app.post("/login")
def login():
    data = request.get_json(silent=True)

    # basic validation: require username and password
    if not data or not data.get("username") or not data.get("password"):
        return jsonify({"error": "username and password are required"}), 400

    db = get_db()

    # look up the user by username
    row = db.execute(
        "SELECT id, username, email, password_hash FROM users WHERE username = ?",
        (data["username"],),
    ).fetchone()

    # generic auth failure (don’t reveal if username or password was wrong)
    if row is None or not check_password_hash(row["password_hash"], data["password"]):
        return jsonify({"error": "invalid username or password"}), 401

    # build token claims
    payload = {
        "sub": str(row["id"]),
        "exp": datetime.utcnow() + timedelta(hours=1),
    }

    token = jwt.encode(payload, app.config["JWT_SECRET"], algorithm="HS256")

    # success: return safe identity + token
    return (
        jsonify(
            {
                "id": row["id"],
                "username": row["username"],
                "email": row["email"],
                "token": token,
            }
        ),
        200,
    )

if __name__ == "__main__":
    app.run(debug=True)
