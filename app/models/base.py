"""SQLAlchemy declarative base shared by all models."""

from app.extensions.db import Base


class ModelBase(Base):
    __abstract__ = True
