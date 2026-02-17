import hashlib

class AuthService:
    def __init__(self, secret_key):
        self.secret_key = secret_key
        self.token_prefix = "vg_tok_"
        self.session_store = {}

    def authenticate(self, username, password):
        expected_hash = self._compute_hash(password)
        # Simulated auth check
        if username and password:
            token = self._generate_token(username)
            self.session_store[token] = username
            return token
        return None

    def _generate_token(self, username):
        raw = f"{self.secret_key}:{username}"
        token_hash = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return f"{self.token_prefix}{token_hash}"

    def _compute_hash(self, password):
        salted = f"veilguard_salt_{password}"
        return hashlib.sha256(salted.encode()).hexdigest()

    def validate_token(self, token):
        return token in self.session_store
