from fastapi import FastAPI, Depends, HTTPException, status, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
import json
from . import crud, models, schemas, security
from .database import SessionLocal, engine
from .connection_manager import manager
from .config import settings

# This creates the DB tables, as before
models.Base.metadata.create_all(bind=engine)
db = SessionLocal()
crud.get_or_create_common_group(db)
db.close()

app = FastAPI(title="Secure Chat API")

# This is a "dependency" that provides a database session to our endpoints.
# It ensures the database connection is always closed after the request is finished.
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# This tells FastAPI where to look for the token (in the Authorization header)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        # Decode the token to get the payload
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    
    # Get the user from the database
    user = crud.get_user_by_username(db, username=username)
    if user is None:
        raise credentials_exception
    return user
def get_current_admin_user(current_user: models.User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="The user does not have admin privileges"
        )
    return current_user
# In src/secure_chat_app/main.py

def get_current_moderator_user(current_user: models.User = Depends(get_current_user)):
    # Check if the user's role is one of the privileged roles
    if current_user.role not in ["admin", "co-admin"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="The user does not have moderator privileges"
        )
    return current_user

@app.get("/")
def read_root():
    return {"status": "Secure Chat API is running"}

# --- NEW: Admin endpoint to add users to the common group ---
@app.post("/groups/common/members/{username_to_add}")
def add_user_to_common_group(
    username_to_add: str,
    db: Session = Depends(get_db),
    moderator_user: models.User = Depends(get_current_moderator_user)
):
    common_group = crud.get_or_create_common_group(db)
    user_to_add = crud.get_user_by_username(db, username=username_to_add)
    if not user_to_add:
        raise HTTPException(status_code=404, detail="User to add not found")
        
    result = crud.add_user_to_group(db, user=user_to_add, group=common_group)

    if result is None:
        raise HTTPException(status_code=409, detail=f"User {username_to_add} is already in the Common Group")
    
    return {"message": f"User {username_to_add} added to Common Group"}

# The user registration endpoint
@app.post("/register", response_model=schemas.User)
def register_user(user: schemas.UserCreate, db: Session = Depends(get_db)):
    # First, check if a user with this username already exists
    db_user = crud.get_user_by_username(db, username=user.username)
    if db_user:
        # If they do, raise a 409 Conflict error
        raise HTTPException(status_code=409, detail="Username already registered")
    
    # If the username is available, create the new user
    return crud.create_user(db=db, user=user)

@app.post("/login")
def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(), 
    db: Session = Depends(get_db)
):
    user = crud.get_user_by_username(db, username=form_data.username)
    if not user or not security.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Create both an access token and a refresh token
    access_token = security.create_access_token(data={"sub": user.username})
    refresh_token = security.create_refresh_token(data={"sub": user.username})
    
    # Store the hashed refresh token in the database
    crud.update_user_refresh_token(db, user=user, refresh_token=refresh_token)
    
    return {
        "access_token": access_token, 
        "token_type": "bearer",
        "refresh_token": refresh_token
    }

@app.post("/admin/transfer-ownership/{username}")
def transfer_admin_ownership(
    username: str,
    db: Session = Depends(get_db),
    current_admin: models.User = Depends(get_current_admin_user)
):
    # Find the user to promote
    new_admin = crud.get_user_by_username(db, username=username)
    if not new_admin:
        raise HTTPException(status_code=404, detail="User to promote not found")
    
    # Safety Checks
    if new_admin.id == current_admin.id:
        raise HTTPException(status_code=400, detail="Cannot transfer ownership to yourself")
    if new_admin.role == "admin":
        raise HTTPException(status_code=409, detail="This user is already the admin")
        
    # Perform the transfer
    crud.transfer_admin_role(db, current_admin=current_admin, new_admin=new_admin)
    
    return {"message": f"Admin ownership transferred to {username}"}

@app.get("/users/me", response_model=schemas.User)
def read_users_me(current_user: schemas.User = Depends(get_current_user)):
    # Because of `Depends(get_current_user)`, this code will only run
    # if the token is valid. The user object is passed to `current_user`.
    return current_user

# In src/secure_chat_app/main.py

@app.patch("/admin/users/{username}/role", response_model=schemas.User)
def update_user_role_endpoint(
    username: str,
    role_update: schemas.UserRoleUpdate,
    db: Session = Depends(get_db),
    moderator_user: models.User = Depends(get_current_moderator_user)
):
    user_to_update = crud.get_user_by_username(db, username=username)
    if not user_to_update:
        raise HTTPException(status_code=404, detail="User not found")
    # Check if the user already has the role being assigned
    if user_to_update.role == role_update.role:
        raise HTTPException(status_code=409, detail=f"User is already a {role_update.role}")
    # RULE 1: Prevent a moderator from changing their own role.
    if user_to_update.id == moderator_user.id:
        raise HTTPException(status_code=403, detail="Moderators cannot change their own role.")
    
    # RULE 2: Prevent anyone from changing the main admin's role.
    if user_to_update.role == "admin":
         raise HTTPException(status_code=403, detail="Cannot change the main admin's role")

    # --- REVISED LOGIC FOR CO-ADMINS ---
    if moderator_user.role == "co-admin":
        # Target user is a co-admin: a co-admin cannot act on them
        if user_to_update.role == "co-admin":
            raise HTTPException(status_code=403, detail="Co-admins cannot manage other co-admins.")
        # Target user is a regular user, but the co-admin is trying to make them an admin
        if role_update.role == "admin":
             raise HTTPException(status_code=403, detail="Co-admins cannot promote users to admin.")
        # Target user is a regular user, and the co-admin is trying to promote them to co-admin
        if user_to_update.role == "user" and role_update.role == "co-admin":
            # This is the only allowed action for a co-admin
            pass # Allow the action to proceed
        else:
            # Block all other actions (like demoting)
            raise HTTPException(status_code=403, detail="Co-admins can only promote users to co-admin.")
    
    # --- REVISED LOGIC FOR ADMIN ---
    if moderator_user.role == "admin":
        if role_update.role == "admin":
             raise HTTPException(status_code=403, detail="Cannot create another admin. Use the transfer-ownership endpoint.")

    updated_user = crud.update_user_role(db, user=user_to_update, new_role=role_update.role)
    return updated_user

@app.websocket("/ws/{token}")
async def websocket_endpoint(websocket: WebSocket, token: str, db: Session = Depends(get_db)):
    # Authenticate the user from the token in the URL
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        user = crud.get_user_by_username(db, username=username)
        if user is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
    except JWTError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    common_group = crud.get_or_create_common_group(db)
    await manager.connect(user.id, websocket)
    await manager.broadcast(f"Info: {user.username} has joined the chat.")
    
    try:
        while True:
            data = await websocket.receive_text()
            
            try:
                # First, try to parse the message as JSON
                message_data = json.loads(data)
                message_type = message_data.get("type")
                
                if message_type == "personal" and "recipient_id" in message_data:
                    recipient_id = int(message_data.get("recipient_id"))
                    content = message_data.get("content", "")
                    
                    # RULE 1: Prevent self-messaging
                    if recipient_id == user.id:
                        await websocket.send_text("Error: You cannot send a message to yourself.")
                    else:
                        # RULE 2: Check for an accepted connection before proceeding
                        connection = crud.get_connection_between_users(db, user1_id=user.id, user2_id=recipient_id)
                        
                        if connection and connection.status == "accepted":
                            conversation = crud.find_private_conversation(db, user1_id=user.id, user2_id=recipient_id)
                            if conversation:
                                crud.create_message(
                                    db, content=content, sender_id=user.id, conversation_id=conversation.id
                                )
                            
                            await manager.send_personal_message(
                                f"(Private) {user.username}: {content}", recipient_id
                            )
                        else:
                            await websocket.send_text("Error: You are not connected with this user.")

                elif message_type == "broadcast":
                    content = message_data.get("content", "")
                    crud.create_message(
                        db, content=content, sender_id=user.id, conversation_id=common_group.id
                    )
                    await manager.broadcast(f"{user.username}: {content}")

            except (json.JSONDecodeError, ValueError):
                # Fallback for simple text, treat as broadcast
                crud.create_message(
                    db, content=data, sender_id=user.id, conversation_id=common_group.id
                )
                await manager.broadcast(f"{user.username}: {data}")

    except WebSocketDisconnect:
        manager.disconnect(user.id)
        await manager.broadcast(f"Info: {user.username} has left the chat.")
@app.get("/groups/common/messages")
def get_common_group_messages(
    skip:int=0,
    limit:int=100,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    common_group = crud.get_or_create_common_group(db)
    # Fetch messages and reverse the list to show oldest first
    messages = crud.get_group_messages(db, group_id=common_group.id)
    return sorted(messages, key=lambda msg: msg.timestamp)

@app.get("/admin/users", response_model=list[schemas.User])
def read_all_users(
    db: Session = Depends(get_db),
    moderator_user: models.User = Depends(get_current_moderator_user)
):
    users = crud.get_users(db)
    return users


@app.get("/users/contacts", response_model=list[schemas.User])
def read_user_contacts(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    # Find the common group
    common_group = crud.get_or_create_common_group(db)
    
    # Check if the current user is actually a member of the group
    if current_user not in common_group.members:
        # If not, they can't see the contact list
        return []
        
    # Return the list of all members in the common group
    return common_group.members

@app.delete("/groups/common/members/{username_to_remove}")
def remove_user_from_common_group(
    username_to_remove: str,
    db: Session = Depends(get_db),
    moderator_user: models.User = Depends(get_current_moderator_user)
):
    # Find the user to remove
    user_to_remove = crud.get_user_by_username(db, username=username_to_remove)
    if not user_to_remove:
        raise HTTPException(status_code=404, detail="User to remove not found")

    # --- PERMISSION LOGIC ---
    # Rule: A co-admin cannot remove another co-admin
    if moderator_user.role == "co-admin" and user_to_remove.role == "co-admin":
        raise HTTPException(status_code=403, detail="Co-admins cannot remove other co-admins from the group.")
    
    # Rule: No one can remove the admin
    if user_to_remove.role == "admin":
        raise HTTPException(status_code=403, detail="The admin cannot be removed from the group.")

    # Get the common group
    common_group = crud.get_or_create_common_group(db)
    
    # Remove the user
    success = crud.remove_user_from_group(db, user=user_to_remove, group=common_group)
    
    if not success:
        raise HTTPException(status_code=404, detail=f"User {username_to_remove} is not in the Common Group.")
    
    return {"message": f"User {username_to_remove} removed from the Common Group"}


@app.post("/connections/request/{username}")
def send_connection_request(
    username: str,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    # Find the user to send the request to
    addressee = crud.get_user_by_username(db, username=username)
    if not addressee:
        raise HTTPException(status_code=404, detail="User not found")

    # --- Safety Checks ---
    if addressee.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot send a connection request to yourself")
    
    existing_connection = crud.get_connection_between_users(db, user1_id=current_user.id, user2_id=addressee.id)
    if existing_connection:
        raise HTTPException(status_code=409, detail="A connection or pending request already exists with this user")
        
    # Create and send the request
    crud.create_connection_request(db, requester=current_user, addressee=addressee)
    
    return {"message": f"Connection request sent to {username}"}

@app.get("/connections/requests/pending", response_model=list[schemas.ConnectionRequest])
def get_pending_requests(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    pending_requests = crud.get_pending_requests_for_user(db, user_id=current_user.id)
    return pending_requests

# In src/secure_chat_app/main.py

@app.patch("/connections/requests/{request_id}", response_model=schemas.ConnectionRequest)
async def respond_to_connection_request( # Make sure it's async
    request_id: int,
    update: schemas.ConnectionUpdate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    # This is your existing logic to find the request and check permissions
    db_connection = crud.get_connection_by_id(db, request_id=request_id)
    
    if not db_connection or db_connection.addressee_id != current_user.id:
        raise HTTPException(status_code=404, detail="Connection request not found")
        
    if db_connection.status != "pending":
        raise HTTPException(status_code=400, detail="This connection request has already been responded to.")
        
    # This is your existing logic to update the status
    updated_connection = crud.update_connection_status(db, request_id=request_id, new_status=update.status)

    requester_id = updated_connection.requester_id
    
    if updated_connection.status == "accepted":
        # This is your existing logic to create the conversation
        crud.create_private_conversation(db, user1=db_connection.requester, user2=db_connection.addressee)
        # This sends the notification
        await manager.send_personal_message(
            f"Info: {current_user.username} accepted your connection request.", requester_id
        )
    elif updated_connection.status == "declined":
        # This sends the notification
        await manager.send_personal_message(
            f"Info: {current_user.username} declined your connection request.", requester_id
        )

    return updated_connection

@app.get("/connections/messages/{username}")
def get_private_messages(
    username: str,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    other_user = crud.get_user_by_username(db, username=username)
    if not other_user:
        raise HTTPException(status_code=404, detail="Other user not found")

    messages = crud.get_private_conversation_messages(
        db, user1_id=current_user.id, user2_id=other_user.id, skip=skip, limit=limit
    )
    return sorted(messages, key=lambda msg: msg.timestamp)


@app.get("/connections/accepted", response_model=list[schemas.ConnectionResponse])
def read_accepted_connections(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    accepted_connections = crud.get_accepted_connections(db, user_id=current_user.id)
    return accepted_connections


@app.delete("/admin/users/{username}")
def delete_user_endpoint(
    username: str,
    db: Session = Depends(get_db),
    admin_user: models.User = Depends(get_current_admin_user)
):
    # Find the user to delete
    user_to_delete = crud.get_user_by_username(db, username=username)
    if not user_to_delete:
        raise HTTPException(status_code=404, detail="User not found")

    # Safety check: prevent the admin from deleting themselves
    if user_to_delete.id == admin_user.id:
        raise HTTPException(status_code=403, detail="Admin cannot delete their own account.")
        
    # Delete the user
    crud.delete_user(db, user=user_to_delete)
    
    return {"message": f"User {username} has been permanently deleted."}


@app.post("/keys/upload")
def upload_public_key(
    key_data: schemas.PublicKey,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    current_user.public_key = key_data.public_key
    db.commit()
    return {"message": "Public key updated successfully"}

@app.get("/keys/{username}", response_model=schemas.PublicKey)
def get_public_key(
    username: str,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    user = crud.get_user_by_username(db, username=username)
    if not user or not user.public_key:
        raise HTTPException(status_code=404, detail="User or public key not found")
    return {"public_key": user.public_key}
# In src/secure_chat_app/main.py

@app.post("/token/refresh")
def refresh_access_token(
    refresh_token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        # Decode the refresh token to get the username
        payload = jwt.decode(refresh_token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
            
        user = crud.get_user_by_username(db, username=username)
        if user is None:
            raise credentials_exception
            
        # Verify the refresh token against the stored hash
        if not security.verify_password(refresh_token, user.hashed_refresh_token):
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception

    # Issue a new access token
    new_access_token = security.create_access_token(data={"sub": user.username})
    return {"access_token": new_access_token, "token_type": "bearer"}

@app.post("/messages/{message_id}/read")
async def mark_message_as_read(
    message_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    # Find the message in the database (we need a new crud function for this)
    message = crud.get_message_by_id(db, message_id=message_id)
    
    # Security check: Ensure the user is a recipient of the message
    if not message or current_user not in message.conversation.members:
        raise HTTPException(status_code=404, detail="Message not found")

    # Update the message status
    crud.update_message_status(db, message=message, new_status="read")
    
    # Send a real-time notification to the original sender
    sender_id = message.sender_id
    await manager.send_personal_message(
        f"Info: Message {message_id} was read by {current_user.username}", sender_id
    )
    
    return {"message": "Status updated to read"}