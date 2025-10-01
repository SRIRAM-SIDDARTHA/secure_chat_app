# secure_chat_app/cli.py

import typer
from secure_chat_app.database import SessionLocal
from secure_chat_app import crud

# This creates our command-line application
app = typer.Typer()

@app.command()
def promote_user(username: str):
    """
    Promotes a user to the 'admin' role.
    """
    db = SessionLocal()
    
    # Find the user in the database
    db_user = crud.get_user_by_username(db, username=username)
    
    if not db_user:
        print(f"User '{username}' not found.")
        raise typer.Exit(code=1)
    
    # Update the user's role
    db_user.role = "admin"
    db.commit()
    
    print(f"Successfully promoted user '{username}' to admin.")

if __name__ == "__main__":
    app()