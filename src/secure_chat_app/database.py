# secure_chat_app/database.py

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.ext.declarative import declarative_base

# 1. Define the database URL. This will create a file named 'chat.db'.
SQLALCHEMY_DATABASE_URL = "sqlite:///./chat.db"

# 2. Create the SQLAlchemy engine.
# The 'connect_args' is needed only for SQLite to allow multi-threaded interaction.
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)

# 3. Create a SessionLocal class. Each instance of this will be a database session.
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# 4. Create a Base class. Our database model classes will inherit from this.
Base = declarative_base()