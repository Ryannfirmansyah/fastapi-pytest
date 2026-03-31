"""
Tugas Individu 4 - Pemrograman Web Lanjutan
Test Case menggunakan pytest untuk microservice FastAPI
Mencakup:
  1. Endpoint CRUD Operasional
  2. Alur Autentikasi (Register/Login)
  3. Pengujian RBAC (Access Denied)

Nama  : Ryan Firmansyah
NIM   : H071241082
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from main import app
from database import Base, get_db

# ── Setup: gunakan database SQLite in-memory untuk testing ────────────────────
SQLALCHEMY_TEST_DATABASE_URL = "sqlite:///./test.db"

engine_test = create_engine(
    SQLALCHEMY_TEST_DATABASE_URL,
    connect_args={"check_same_thread": False}
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine_test)

def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db

@pytest.fixture(autouse=True)
def setup_database():
    """Buat tabel sebelum setiap test, hapus setelah selesai."""
    Base.metadata.create_all(bind=engine_test)
    yield
    Base.metadata.drop_all(bind=engine_test)

client = TestClient(app)

# ═════════════════════════════════════════════════════════════════════════════
# HELPER FUNCTIONS
# ═════════════════════════════════════════════════════════════════════════════

def register_user(username="testuser", password="password123", role="user"):
    return client.post("/auth/register", json={
        "username": username,
        "password": password,
        "role": role
    })

def login_user(username="testuser", password="password123"):
    response = client.post("/auth/login", json={
        "username": username,
        "password": password
    })
    return response.json().get("access_token")

def get_admin_token():
    register_user(username="adminuser", password="adminpass", role="admin")
    return login_user(username="adminuser", password="adminpass")

def get_user_token():
    register_user(username="regularuser", password="userpass", role="user")
    return login_user(username="regularuser", password="userpass")

def auth_header(token):
    return {"Authorization": f"Bearer {token}"}

def create_item_as_admin(name="Laptop Test", price=5000000.0):
    token = get_admin_token()
    response = client.post("/items/", json={
        "name": name,
        "description": "Item untuk testing",
        "price": price,
        "is_available": True
    }, headers=auth_header(token))
    return response


# ═════════════════════════════════════════════════════════════════════════════
# 1. PENGUJIAN AUTENTIKASI (Register & Login)
# ═════════════════════════════════════════════════════════════════════════════

class TestAuthentication:

    def test_register_user_berhasil(self):
        """Register user baru harus berhasil dengan status 200."""
        response = register_user()
        assert response.status_code == 200
        data = response.json()
        assert data["username"] == "testuser"
        assert data["role"] == "user"
        assert "id" in data

    def test_register_admin_berhasil(self):
        """Register sebagai admin harus berhasil."""
        response = register_user(username="adminuser", role="admin")
        assert response.status_code == 200
        assert response.json()["role"] == "admin"

    def test_register_username_duplikat(self):
        """Register dengan username yang sama harus gagal (400)."""
        register_user(username="duplikat")
        response = register_user(username="duplikat")
        assert response.status_code == 400
        assert "sudah digunakan" in response.json()["detail"]

    def test_login_berhasil(self):
        """Login dengan kredensial benar harus mengembalikan access_token."""
        register_user()
        response = client.post("/auth/login", json={
            "username": "testuser",
            "password": "password123"
        })
        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"

    def test_login_password_salah(self):
        """Login dengan password salah harus mengembalikan 401."""
        register_user()
        response = client.post("/auth/login", json={
            "username": "testuser",
            "password": "passwordsalah"
        })
        assert response.status_code == 401
        assert "salah" in response.json()["detail"]

    def test_login_username_tidak_ada(self):
        """Login dengan username yang tidak terdaftar harus 401."""
        response = client.post("/auth/login", json={
            "username": "tidakada",
            "password": "apapun"
        })
        assert response.status_code == 401


# ═════════════════════════════════════════════════════════════════════════════
# 2. PENGUJIAN CRUD OPERASIONAL
# ═════════════════════════════════════════════════════════════════════════════

class TestCRUDItems:

    # ── CREATE ──────────────────────────────────────────────────────────────
    def test_create_item_sebagai_admin(self):
        """Admin dapat membuat item baru (201)."""
        response = create_item_as_admin(name="Laptop Gaming")
        assert response.status_code == 201
        data = response.json()
        assert data["name"] == "Laptop Gaming"
        assert data["price"] == 5000000.0
        assert data["is_available"] is True
        assert "id" in data

    def test_create_item_validasi_price_nol(self):
        """Membuat item dengan harga 0 atau negatif harus gagal (422)."""
        token = get_admin_token()
        response = client.post("/items/", json={
            "name": "Item Gratis",
            "price": 0
        }, headers=auth_header(token))
        assert response.status_code == 422

    def test_create_item_tanpa_name(self):
        """Membuat item tanpa nama harus gagal (422)."""
        token = get_admin_token()
        response = client.post("/items/", json={
            "price": 100000
        }, headers=auth_header(token))
        assert response.status_code == 422

    # ── READ ─────────────────────────────────────────────────────────────────
    def test_get_semua_items(self):
        """GET /items/ harus mengembalikan list item."""
        create_item_as_admin(name="Item A", price=100000)
        create_item_as_admin(name="Item B", price=200000)
        response = client.get("/items/")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)
        assert len(data) == 2

    def test_get_items_kosong(self):
        """GET /items/ saat tidak ada data harus mengembalikan list kosong."""
        response = client.get("/items/")
        assert response.status_code == 200
        assert response.json() == []

    def test_get_item_by_id(self):
        """GET /items/{id} dengan ID valid harus mengembalikan item."""
        item_id = create_item_as_admin().json()["id"]
        response = client.get(f"/items/{item_id}")
        assert response.status_code == 200
        assert response.json()["id"] == item_id

    def test_get_item_tidak_ditemukan(self):
        """GET /items/{id} dengan ID tidak ada harus mengembalikan 404."""
        response = client.get("/items/9999")
        assert response.status_code == 404
        assert "tidak ditemukan" in response.json()["detail"]

    # ── UPDATE ───────────────────────────────────────────────────────────────
    def test_update_item_sebagai_admin(self):
        """Admin dapat mengupdate item."""
        item_id = create_item_as_admin(name="Item Lama").json()["id"]
        token = get_admin_token()
        response = client.put(f"/items/{item_id}", json={
            "name": "Item Baru",
            "price": 999000.0
        }, headers=auth_header(token))
        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "Item Baru"
        assert data["price"] == 999000.0

    def test_update_item_tidak_ditemukan(self):
        """Update item dengan ID tidak ada harus 404."""
        token = get_admin_token()
        response = client.put("/items/9999", json={"name": "X"}, headers=auth_header(token))
        assert response.status_code == 404

    # ── DELETE ───────────────────────────────────────────────────────────────
    def test_delete_item_sebagai_admin(self):
        """Admin dapat menghapus item."""
        item_id = create_item_as_admin().json()["id"]
        token = get_admin_token()
        response = client.delete(f"/items/{item_id}", headers=auth_header(token))
        assert response.status_code == 200
        assert "berhasil dihapus" in response.json()["message"]
        # Verifikasi item benar-benar terhapus
        check = client.get(f"/items/{item_id}")
        assert check.status_code == 404

    def test_delete_item_tidak_ditemukan(self):
        """Delete item dengan ID tidak ada harus 404."""
        token = get_admin_token()
        response = client.delete("/items/9999", headers=auth_header(token))
        assert response.status_code == 404


# ═════════════════════════════════════════════════════════════════════════════
# 3. PENGUJIAN RBAC (Role-Based Access Control)
# ═════════════════════════════════════════════════════════════════════════════

class TestRBAC:

    def test_user_biasa_tidak_bisa_create_item(self):
        """User dengan role 'user' tidak dapat membuat item (403 Forbidden)."""
        token = get_user_token()
        response = client.post("/items/", json={
            "name": "Item Coba",
            "price": 50000
        }, headers=auth_header(token))
        assert response.status_code == 403
        assert "Akses ditolak" in response.json()["detail"]

    def test_user_biasa_tidak_bisa_update_item(self):
        """User dengan role 'user' tidak dapat mengupdate item (403 Forbidden)."""
        item_id = create_item_as_admin().json()["id"]
        token = get_user_token()
        response = client.put(f"/items/{item_id}", json={"name": "Coba Edit"}, headers=auth_header(token))
        assert response.status_code == 403

    def test_user_biasa_tidak_bisa_delete_item(self):
        """User dengan role 'user' tidak dapat menghapus item (403 Forbidden)."""
        item_id = create_item_as_admin().json()["id"]
        token = get_user_token()
        response = client.delete(f"/items/{item_id}", headers=auth_header(token))
        assert response.status_code == 403

    def test_request_tanpa_token_ditolak(self):
        """Request ke endpoint protected tanpa token harus ditolak (401)."""
        response = client.post("/items/", json={"name": "X", "price": 100})
        assert response.status_code == 401

    def test_request_dengan_token_tidak_valid(self):
        """Request dengan token palsu harus ditolak (401)."""
        response = client.post("/items/", json={
            "name": "Item Palsu",
            "price": 100
        }, headers={"Authorization": "Bearer tokenpalsubanget"})
        assert response.status_code == 401

    def test_user_biasa_bisa_read_items(self):
        """User dengan role 'user' tetap bisa membaca daftar item (200)."""
        create_item_as_admin(name="Item Publik")
        response = client.get("/items/")
        assert response.status_code == 200
        assert len(response.json()) >= 1

    def test_admin_bisa_full_crud(self):
        """Admin memiliki akses penuh ke semua operasi CRUD."""
        token = get_admin_token()
        headers = auth_header(token)

        # Create
        r = client.post("/items/", json={"name": "Full CRUD", "price": 777000}, headers=headers)
        assert r.status_code == 201
        item_id = r.json()["id"]

        # Read
        r = client.get(f"/items/{item_id}")
        assert r.status_code == 200

        # Update
        r = client.put(f"/items/{item_id}", json={"price": 888000}, headers=headers)
        assert r.status_code == 200
        assert r.json()["price"] == 888000

        # Delete
        r = client.delete(f"/items/{item_id}", headers=headers)
        assert r.status_code == 200
