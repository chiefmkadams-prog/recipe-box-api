from werkzeug.security import generate_password_hash, check_password_hash

def hash_password(plaintext_password: str) -> str:
    """Turn a plaintext password into a one-way hash for storage."""
    return generate_password_hash(plaintext_password)

def verify_password(stored_hash: str, candidate_password: str) -> bool:
    """Check if a candidate password matches the stored hash."""
    return check_password_hash(stored_hash, candidate_password)