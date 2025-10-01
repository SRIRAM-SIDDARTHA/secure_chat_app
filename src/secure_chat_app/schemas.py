
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

# This schema is used when a user sends data to CREATE an account.
# We expect a username and a password.
class UserCreate(BaseModel):
    username: str = Field(...,min_length=4)
    password: str= Field(...,min_length=6)

# This schema is used when we RETURN user data from our API.
# We only want to send back safe information (never the password).
class User(BaseModel):
    id: int
    username: str
    role: str
    # This tells Pydantic to read the data from our SQLAlchemy model.
    model_config = ConfigDict(from_attributes=True)

class UserRoleUpdate(BaseModel):
    # Use Literal to restrict the role to specific allowed values
    role: Literal["admin", "co-admin", "user"]

class ConnectionRequest(BaseModel):
    id: int
    requester: User # This will show the full user object of the sender
    status: str

    model_config = ConfigDict(from_attributes=True)

class ConnectionUpdate(BaseModel):
    status: Literal["accepted", "declined"]

class ConnectionResponse(BaseModel):
    id: int
    requester: User
    addressee: User # This will show the other user in the connection
    status: str

    model_config = ConfigDict(from_attributes=True)

class PublicKey(BaseModel):
    public_key: str