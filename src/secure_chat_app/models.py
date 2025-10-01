# secure_chat_app/models.py

import datetime
from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey, Table
from sqlalchemy.orm import relationship
from .database import Base

# This is an "association table" for our many-to-many relationship.
# It links Users to the Conversations they are members of.
conversation_members = Table(
    'conversation_members',
    Base.metadata,
    Column('user_id', Integer, ForeignKey('users.id'), primary_key=True),
    Column('conversation_id', Integer, ForeignKey('conversations.id'), primary_key=True)
)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="user", nullable=False) # Roles: "admin", "co-admin", "user"
    public_key = Column(Text, nullable=True)
    hashed_refresh_token = Column(String, nullable=True)
    # This links a user to all the conversations they are a part of.
    conversations = relationship(
        "Conversation",
        secondary=conversation_members,
        back_populates="members"
    )
    sent_requests = relationship(
        "Connection",
        foreign_keys="[Connection.requester_id]",
        back_populates="requester"
    )
    received_requests = relationship(
        "Connection",
        foreign_keys="[Connection.addressee_id]",
        back_populates="addressee"
    )

class Connection(Base):
    __tablename__ = "connections"
    id = Column(Integer, primary_key=True, index=True)
    requester_id = Column(Integer, ForeignKey("users.id"))
    addressee_id = Column(Integer, ForeignKey("users.id"))
    status = Column(String, default="pending") # Values: pending, accepted, declined
    
    requester = relationship("User", foreign_keys=[requester_id], back_populates="sent_requests")
    addressee = relationship("User", foreign_keys=[addressee_id], back_populates="received_requests")

class Conversation(Base):
    __tablename__ = "conversations"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=True)  # e.g., "Common Group"
    is_group = Column(Boolean, default=False)

    # This links a conversation to all of its user members.
    members = relationship(
        "User",
        secondary=conversation_members,
        back_populates="conversations"
    )
    messages = relationship("Message", back_populates="conversation")

class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True, index=True)
    # Note: This will store the ENCRYPTED message content.
    content = Column(String, nullable=False)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    sender_id = Column(Integer, ForeignKey("users.id"))
    conversation_id = Column(Integer, ForeignKey("conversations.id"))
    status = Column(String, default="sent") # Values: sent, delivered, read

    sender = relationship("User")
    conversation = relationship("Conversation", back_populates="messages")