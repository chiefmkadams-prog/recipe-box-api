from password_utils import hash_password, verify_password

def main():
    # DO NOT use a real password here
    sample_password = "My-Sample-Pass-123!"  

    # create a hash to "store" in the database
    stored_hash = hash_password(sample_password)
    print("Stored hash:", stored_hash)

    # pretend the user typed the correct password
    print("Correct password matches:",
          verify_password(stored_hash, "My-Sample-Pass-123!"))

    # pretend the user typed a wrong password
    print("Wrong password matches:",
          verify_password(stored_hash, "Wrong-Pass-999!"))

if __name__ == "__main__":
    main()