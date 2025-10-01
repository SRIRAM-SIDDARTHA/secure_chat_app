# secure_chat_app/crud.py
from sqlalchemy import or_
from sqlalchemy.orm import Session
from . import models, schemas, security

# A function to read a user by their username
def get_user_by_username(db: Session, username: str):
    # Query the database for the first user matching the username
    return db.query(models.User).filter(models.User.username == username).first()

# A function to create a new user
def create_user(db: Session, user: schemas.UserCreate):
    # 1. Hash the password from the incoming data
    hashed_password = security.get_password_hash(user.password)
    
    # 2. Create a SQLAlchemy User model instance
    db_user = models.User(username=user.username, hashed_password=hashed_password)
    
    # 3. Add the instance to the session, commit to the DB, and refresh
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    
    return db_user

def get_or_create_common_group(db: Session):
    # Check if the common group already exists
    common_group = db.query(models.Conversation).filter(
        models.Conversation.name == "Common Group",
        models.Conversation.is_group 
    ).first()

    # If not, create it
    if not common_group:
        common_group = models.Conversation(name="Common Group", is_group=True)
        db.add(common_group)
        db.commit()
        db.refresh(common_group)
    return common_group

def add_user_to_group(db: Session, user: models.User, group: models.Conversation):
    
    # Check if the user is already a member of the group
    if user in group.members:
        # If so, do nothing and return None to indicate no change was made
        return None
    # Add the user to the group's members list and commit
    group.members.append(user)
    db.commit()
    return group

def update_user_role(db: Session, user: models.User, new_role: str):
    # Update the user's role attribute
    user.role = new_role
    # Commit the change to the database
    db.commit()
    # Refresh the user object to reflect the change
    db.refresh(user)
    return user

def transfer_admin_role(db: Session, current_admin: models.User, new_admin: models.User):
    # Demote the current admin to 'co-admin'
    current_admin.role = "co-admin"
    # Promote the new user to 'admin'
    new_admin.role = "admin"
    
    # Add both changes to the session and commit them together
    db.add(current_admin)
    db.add(new_admin)
    db.commit()
    
    # Refresh both objects to reflect the changes
    db.refresh(current_admin)
    db.refresh(new_admin)

def create_message(db: Session, content: str, sender_id: int, conversation_id: int):
    # Create a new Message database model instance
        db_message = models.Message(
        content=content,
        sender_id=sender_id,
        conversation_id=conversation_id
        )
        db.add(db_message)
        db.commit()
        db.refresh(db_message)
        return db_message
        

def get_group_messages(db: Session, group_id: int, skip: int = 0, limit: int = 100):
    return db.query(models.Message).filter(
        models.Message.conversation_id == group_id
    ).order_by(models.Message.timestamp.desc()).offset(skip).limit(limit).all()


def get_users(db: Session):
    return db.query(models.User).all()

def remove_user_from_group(db: Session, user: models.User, group: models.Conversation):
    # Check if the user is a member of the group
    if user in group.members:
        # If so, remove them from the group's members list and commit
        group.members.remove(user)
        db.commit()
        return True
    # Return False to indicate the user was not in the group
    return 


def get_connection_between_users(db: Session, user1_id: int, user2_id: int):
    # Check for a connection in either direction
    return db.query(models.Connection).filter(
        or_(
            (models.Connection.requester_id == user1_id and models.Connection.addressee_id == user2_id),
            (models.Connection.requester_id == user2_id and models.Connection.addressee_id == user1_id)
        )
    ).first()

def create_connection_request(db: Session, requester: models.User, addressee: models.User):
    db_connection = models.Connection(requester_id=requester.id, addressee_id=addressee.id, status="pending")
    db.add(db_connection)
    db.commit()
    db.refresh(db_connection)
    return db_connection

def get_pending_requests_for_user(db: Session, user_id: int):
    return db.query(models.Connection).filter(
        models.Connection.addressee_id == user_id,
        models.Connection.status == "pending"
    ).all()

def update_connection_status(db: Session, request_id: int, new_status: str):
    db_connection = db.query(models.Connection).filter(models.Connection.id == request_id).first()
    if db_connection:
        db_connection.status = new_status
        db.commit()
        db.refresh(db_connection)
    return db_connection

def get_connection_by_id(db: Session, request_id: int):
    return db.query(models.Connection).filter(models.Connection.id == request_id).first()


def create_private_conversation(db: Session, user1: models.User, user2: models.User):
    # Create a new conversation that is not a group
    db_conversation = models.Conversation(is_group=False)
    
    # Add both users as members
    db_conversation.members.append(user1)
    db_conversation.members.append(user2)
    
    db.add(db_conversation)
    db.commit()
    db.refresh(db_conversation)
    return db_conversation


def find_private_conversation(db: Session, user1_id: int, user2_id: int):
    # This query finds a non-group conversation that contains both users
    return db.query(models.Conversation).filter(
        models.Conversation.is_group == False,
        models.Conversation.members.any(models.User.id == user1_id),
        models.Conversation.members.any(models.User.id == user2_id)
    ).first()


def get_private_conversation_messages(db: Session, user1_id: int, user2_id: int, skip: int = 0, limit: int = 100):
    conversation = find_private_conversation(db, user1_id=user1_id, user2_id=user2_id)
    if not conversation:
        return []
    
    messages = db.query(models.Message).filter(
        models.Message.conversation_id == conversation.id
    ).order_by(models.Message.timestamp.desc()).offset(skip).limit(limit).all()
    
    return messages

def get_accepted_connections(db: Session, user_id: int):
    # Find all connections where the user is either the requester or addressee
    # and the status is 'accepted'.
    return db.query(models.Connection).filter(
        or_(models.Connection.requester_id == user_id, models.Connection.addressee_id == user_id),
        models.Connection.status == "accepted"
    ).all()

def delete_user(db: Session, user: models.User):
    db.delete(user)
    db.commit()

def update_user_refresh_token(db: Session, user: models.User, refresh_token: str):
    # We store a hash of the refresh token for security
    user.hashed_refresh_token = security.get_password_hash(refresh_token)
    db.commit()
    db.refresh(user)

def update_message_status(db: Session, message: models.Message, new_status: str):
    message.status = new_status
    db.commit()
    db.refresh(message)
    return message

def get_message_by_id(db: Session, message_id: int):
    return db.query(models.Message).filter(models.Message.id == message_id).first()