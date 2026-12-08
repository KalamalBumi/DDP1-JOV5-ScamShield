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

from PIL import Image
import pytesseract


class TesseractMissingError(Exception):
    pass


def extract_text(image: Image.Image) -> str:
    image = image.convert("RGB")
    try:
        text = pytesseract.image_to_string(image, lang="ind+eng")
    except pytesseract.TesseractNotFoundError:
        raise TesseractMissingError(
            "Tesseract OCR belum terpasang atau belum ada di PATH. Lihat README untuk cara instalasi."
        )
    except pytesseract.TesseractError:
        text = pytesseract.image_to_string(image, lang="eng")
    return text.strip()