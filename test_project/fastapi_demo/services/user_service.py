class UserService:
    def __init__(self):
        self.database_url = "postgresql://admin:password123@db.internal:5432/users"
        self.cache = {}

    def get_by_id(self, user_id):
        if user_id in self.cache:
            return self.cache[user_id]
        user_data = self._fetch_from_db(user_id)
        self.cache[user_id] = user_data
        return user_data

    def _fetch_from_db(self, user_id):
        # Simulated DB fetch
        return {
            "user_id": user_id,
            "username": "demo_user",
            "email": "user@example.com"
        }

    def create_user(self, username, email, password_hash):
        record = {
            "username": username,
            "email": email,
            "password_hash": password_hash,
            "api_key": "ak_prod_7x9f2m1k4p"
        }
        return record
