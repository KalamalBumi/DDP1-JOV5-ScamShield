# Mengubah screenshot pesan menjadi teks (OCR)
from PIL import Image
import pytesseract


def extract_text(image: Image.Image) -> str:
    image = image.convert("RGB")
    try:
        text = pytesseract.image_to_string(image, lang="ind+eng")
    except pytesseract.TesseractError:
        text = pytesseract.image_to_string(image, lang="eng")
    return text.strip()