"""WSGI entry point: gunicorn --workers 1 --threads 4 --bind 0.0.0.0:5000 wsgi:app"""
from app.app import app

__all__ = ["app"]
