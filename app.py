from flask import Flask, render_template, request, send_file
from PIL import Image
from cryptography.fernet import Fernet
import base64
import hashlib
import os

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# --------------------------------------------------
# Generate encryption key from password
# --------------------------------------------------

def generate_key(password):
    hash_value = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(hash_value)


# --------------------------------------------------
# Convert text to binary
# --------------------------------------------------

def text_to_binary(text):
    return ''.join(format(byte, '08b') for byte in text.encode())


# --------------------------------------------------
# Convert binary to text
# --------------------------------------------------

def binary_to_text(binary):
    data = bytearray()

    for i in range(0, len(binary), 8):
        byte = binary[i:i + 8]

        if len(byte) == 8:
            data.append(int(byte, 2))

    return data.decode(errors="ignore")


# --------------------------------------------------
# Hide encrypted message inside image
# --------------------------------------------------

def encode_image(input_image, output_image, message):

    image = Image.open(input_image).convert("RGB")

    encrypted_data = message.encode()
    binary_data = ''.join(format(byte, '08b') for byte in encrypted_data)

    # End marker
    binary_data += "1111111111111110"

    pixels = list(image.getdata())

    if len(binary_data) > len(pixels) * 3:
        raise ValueError("Message is too large for this image.")

    new_pixels = []
    data_index = 0

    for pixel in pixels:

        r, g, b = pixel
        channels = [r, g, b]

        for i in range(3):

            if data_index < len(binary_data):

                channels[i] = (
                    channels[i] & ~1
                ) | int(binary_data[data_index])

                data_index += 1

        new_pixels.append(tuple(channels))

    new_image = Image.new("RGB", image.size)
    new_image.putdata(new_pixels)
    new_image.save(output_image, "PNG")


# --------------------------------------------------
# Extract hidden message
# --------------------------------------------------

def decode_image(image_path):

    image = Image.open(image_path).convert("RGB")

    binary_data = ""

    for pixel in image.getdata():

        for channel in pixel:
            binary_data += str(channel & 1)

    end_marker = "1111111111111110"

    position = binary_data.find(end_marker)

    if position == -1:
        raise ValueError("No hidden message found.")

    binary_data = binary_data[:position]

    return binary_to_text(binary_data)


# --------------------------------------------------
# Home Page
# --------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


# --------------------------------------------------
# Encode
# --------------------------------------------------

@app.route("/encode", methods=["POST"])
def encode():

    try:

        image = request.files["image"]
        message = request.form["message"]
        password = request.form["password"]

        if not image or not message or not password:
            return "Please provide image, message and password."

        # Generate encryption key
        key = generate_key(password)

        cipher = Fernet(key)

        # Encrypt message
        encrypted_message = cipher.encrypt(
            message.encode()
        ).decode()

        input_path = os.path.join(
            UPLOAD_FOLDER,
            "original.png"
        )

        output_path = os.path.join(
            UPLOAD_FOLDER,
            "stego_image.png"
        )

        image.save(input_path)

        # Hide encrypted message
        encode_image(
            input_path,
            output_path,
            encrypted_message
        )

        return send_file(
            output_path,
            as_attachment=True,
            download_name="secure_stego_image.png"
        )

    except Exception as e:

        return f"Encoding Error: {str(e)}"


# --------------------------------------------------
# Decode
# --------------------------------------------------

@app.route("/decode", methods=["POST"])
def decode():

    try:

        image = request.files["image"]
        password = request.form["password"]

        if not image or not password:
            return "Please provide image and password."

        image_path = os.path.join(
            UPLOAD_FOLDER,
            "received.png"
        )

        image.save(image_path)

        # Extract encrypted message
        encrypted_message = decode_image(image_path)

        # Generate key
        key = generate_key(password)

        cipher = Fernet(key)

        # Decrypt
        decrypted_message = cipher.decrypt(
            encrypted_message.encode()
        ).decode()

        return f"""
        <h2>Message Successfully Decrypted</h2>
        <p>{decrypted_message}</p>
        <br>
        <a href="/">Back</a>
        """

    except Exception:

        return """
        <h2>❌ Decryption Failed</h2>
        <p>Wrong password or no valid hidden message found.</p>
        <br>
        <a href="/">Back</a>
        """


# --------------------------------------------------
# Run Server
# --------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True)