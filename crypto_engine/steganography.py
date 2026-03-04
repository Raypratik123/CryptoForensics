"""
Image Steganography Module
=============================
Hide secret messages inside images using LSB (Least Significant Bit) technique.

Steganography is the practice of concealing information within non-secret data.
Unlike encryption (which makes data unreadable), steganography hides the
very existence of the secret message.

Technique: LSB (Least Significant Bit) Embedding
- Modify the least significant bit of pixel color values
- Changes are imperceptible to the human eye
- Each pixel's RGB channels can store 3 bits of data

Forensic Relevance:
- Anti-forensics: Criminals may use steganography to hide data
- Steganalysis: Detecting hidden data in images
- Digital watermarking: Proving image ownership

Author: Pratik Ray (https://github.com/Raypratik123)
Reference: "Information Hiding: Steganography and Watermarking" (Katzenbeisser & Petitcolas)
"""

import os
import time
from PIL import Image
import numpy as np


def text_to_binary(text: str) -> str:
    """Convert text to binary string."""
    return ''.join(format(byte, '08b') for byte in text.encode('utf-8'))


def binary_to_text(binary: str) -> str:
    """Convert binary string back to text."""
    bytes_list = [binary[i:i+8] for i in range(0, len(binary), 8)]
    return bytes(''.join(chr(int(b, 2)) for b in bytes_list if len(b) == 8), 'utf-8').decode('utf-8', errors='replace')


def encode_image(image_path: str, secret_message: str, output_path: str = None) -> dict:
    """
    Hide a secret message inside an image using LSB steganography.
    
    Process:
    1. Convert message to binary
    2. Add delimiter to mark end of message
    3. Modify LSBs of pixel color channels
    4. Save modified image (PNG to avoid lossy compression)
    
    Args:
        image_path: Path to the carrier image
        secret_message: Message to hide
        output_path: Path for the output image (default: stego_<original>)
    
    Returns:
        Dictionary with operation metadata
    """
    if not os.path.exists(image_path):
        raise FileNotFoundError(f"Image not found: {image_path}")
    
    start = time.time()
    
    # Load image
    img = Image.open(image_path)
    if img.mode != 'RGB':
        img = img.convert('RGB')
    
    pixels = np.array(img)
    flat_pixels = pixels.flatten()
    
    # Prepare message with delimiter
    delimiter = "<<END>>"
    full_message = secret_message + delimiter
    binary_message = text_to_binary(full_message)
    
    # Check capacity
    max_capacity = len(flat_pixels)  # 1 bit per color channel value
    max_chars = max_capacity // 8
    
    if len(binary_message) > max_capacity:
        raise ValueError(
            f"Message too large for this image. "
            f"Max capacity: ~{max_chars} characters. "
            f"Message length: {len(full_message)} characters."
        )
    
    # LSB embedding
    for i in range(len(binary_message)):
        flat_pixels[i] = (flat_pixels[i] & 0xFE) | int(binary_message[i])
    
    # Reconstruct image
    stego_pixels = flat_pixels.reshape(pixels.shape)
    stego_img = Image.fromarray(stego_pixels.astype('uint8'), 'RGB')
    
    # Save as PNG (lossless - important for steganography!)
    if output_path is None:
        base, _ = os.path.splitext(image_path)
        output_path = f"{base}_stego.png"
    
    if not output_path.lower().endswith('.png'):
        output_path = os.path.splitext(output_path)[0] + '.png'
    
    stego_img.save(output_path, 'PNG')
    
    elapsed = time.time() - start
    
    # Calculate statistics
    original_size = os.path.getsize(image_path)
    stego_size = os.path.getsize(output_path)
    utilization = (len(binary_message) / max_capacity) * 100
    
    return {
        "technique": "LSB (Least Significant Bit) Steganography",
        "carrier_image": os.path.basename(image_path),
        "output_image": output_path,
        "image_dimensions": f"{img.width}x{img.height}",
        "message_length": len(secret_message),
        "bits_embedded": len(binary_message),
        "max_capacity_chars": max_chars,
        "capacity_utilization": f"{utilization:.2f}%",
        "original_file_size": original_size,
        "stego_file_size": stego_size,
        "time_ms": round(elapsed * 1000, 2),
        "forensic_note": "Image saved as PNG (lossless). JPEG compression would destroy hidden data.",
    }


def decode_image(stego_image_path: str) -> dict:
    """
    Extract hidden message from a steganographic image.
    
    Process:
    1. Read pixel values
    2. Extract LSBs
    3. Convert binary to text
    4. Find delimiter to determine message end
    
    Args:
        stego_image_path: Path to the steganographic image
    
    Returns:
        Dictionary with extracted message and metadata
    """
    if not os.path.exists(stego_image_path):
        raise FileNotFoundError(f"Image not found: {stego_image_path}")
    
    start = time.time()
    
    img = Image.open(stego_image_path)
    if img.mode != 'RGB':
        img = img.convert('RGB')
    
    pixels = np.array(img)
    flat_pixels = pixels.flatten()
    
    # Extract LSBs
    binary_data = ''
    extracted_text = ''
    
    for i in range(len(flat_pixels)):
        binary_data += str(flat_pixels[i] & 1)
        
        # Check every 8 bits for delimiter
        if len(binary_data) % 8 == 0 and len(binary_data) >= 56:  # 7 chars min for <<END>>
            try:
                current_text = binary_to_text(binary_data)
                if "<<END>>" in current_text:
                    extracted_text = current_text[:current_text.index("<<END>>")]
                    break
            except:
                continue
    
    elapsed = time.time() - start
    
    if not extracted_text and not binary_data:
        return {
            "status": "No hidden message found",
            "message": "",
            "time_ms": round(elapsed * 1000, 2),
        }
    
    return {
        "technique": "LSB Extraction",
        "image": os.path.basename(stego_image_path),
        "message": extracted_text,
        "message_length": len(extracted_text),
        "bits_extracted": len(binary_data),
        "time_ms": round(elapsed * 1000, 2),
        "forensic_note": "Message successfully extracted from image LSBs.",
    }


def analyze_image_for_steganography(image_path: str) -> dict:
    """
    Perform differential steganalysis on an image.
    
    Strategy: Sequential LSB embedding modifies pixel LSBs from the start of
    the flattened pixel array. By comparing statistical properties of the
    first region (head) against the last region (tail), we can detect embedding
    even in synthetic or gradient images — since the effect is differential.
    
    Tests (all head-vs-tail comparisons):
    1. Autocorrelation difference — embedding breaks spatial LSB correlation in head only.
    2. Chi-square (PoV) difference — embedding equalizes value-pairs in head only.
    3. Run-length difference — random data produces shorter runs in head.
    4. Byte entropy difference — random data increases entropy in head.
    
    Args:
        image_path: Path to the image to analyze
    
    Returns:
        Dictionary with steganalysis results
    """
    if not os.path.exists(image_path):
        raise FileNotFoundError(f"Image not found: {image_path}")
    
    start = time.time()
    
    img = Image.open(image_path)
    if img.mode != 'RGB':
        img = img.convert('RGB')
    
    pixels = np.array(img, dtype=np.int16)
    flat_pixels = pixels.flatten()
    total = len(flat_pixels)
    
    # Global LSB stats
    lsbs = (flat_pixels & 1).astype(np.int8)
    zeros = int(np.sum(lsbs == 0))
    ones = int(np.sum(lsbs == 1))
    lsb_ratio = float(zeros / ones) if ones > 0 else 0.0
    
    # Split image into head (first 30%) and tail (last 30%)
    segment = max(total * 3 // 10, 256)
    lsb_head = lsbs[:segment]
    lsb_tail = lsbs[-segment:]
    head_pixels = flat_pixels[:segment]
    tail_pixels = flat_pixels[-segment:]
    
    # ===========================================================
    # TEST 1: Direct delimiter / payload detection
    # Try to extract LSBs and look for the <<END>> delimiter
    # used by common LSB steganography tools. This is the most
    # reliable test (signature-based detection).
    # ===========================================================
    delimiter_binary = text_to_binary("<<END>>")
    # Scan first portion of LSBs for the delimiter pattern
    max_scan = min(total, 100000)  # limit scan to first 100K values
    lsb_string = ''.join(str(b) for b in lsbs[:max_scan])
    delimiter_found = delimiter_binary in lsb_string
    
    # Also check if extractable text looks like valid UTF-8
    payload_readable = False
    if delimiter_found:
        idx = lsb_string.index(delimiter_binary)
        payload_bits = lsb_string[:idx]
        try:
            if len(payload_bits) >= 8:
                payload_bytes = bytes(
                    int(payload_bits[i:i+8], 2)
                    for i in range(0, len(payload_bits) - len(payload_bits) % 8, 8)
                )
                payload_text = payload_bytes.decode('utf-8', errors='strict')
                payload_readable = len(payload_text) > 0 and payload_text.isprintable()
        except Exception:
            pass
    
    delimiter_suspicious = delimiter_found
    
    # ===========================================================
    # TEST 1: Differential autocorrelation
    # Compute autocorrelation of LSBs at lags 1-3 for head and tail.
    # In a clean image both regions are similar.
    # In a stego image the head autocorrelation drops (LSBs become random).
    # ===========================================================
    def lsb_autocorrelation(lsb_arr, lag=1):
        if len(lsb_arr) <= lag:
            return 0.0
        arr = lsb_arr.astype(np.float64)
        m = np.mean(arr)
        v = np.var(arr)
        if v < 1e-10:
            return 0.0
        return float(np.mean((arr[:-lag] - m) * (arr[lag:] - m)) / v)
    
    ac_head = [lsb_autocorrelation(lsb_head, lag) for lag in (1, 2, 3)]
    ac_tail = [lsb_autocorrelation(lsb_tail, lag) for lag in (1, 2, 3)]
    ac_head_avg = float(np.mean([abs(a) for a in ac_head]))
    ac_tail_avg = float(np.mean([abs(a) for a in ac_tail]))
    ac_diff = ac_tail_avg - ac_head_avg  # positive → tail has more structure → head was randomized
    ac_suspicious = bool(ac_diff > 0.015)
    
    # ===========================================================
    # TEST 2: Differential chi-square (Pairs of Values)
    # Embedding equalizes value-pair frequencies → lower PoV chi-square.
    # Compare head and tail segments.
    # ===========================================================
    def chi_sq_pov(seg):
        hist = np.bincount(seg.astype(np.intp), minlength=256)
        chi = 0.0
        n = 0
        for j in range(0, 256, 2):
            exp = (hist[j] + hist[j + 1]) / 2.0
            if exp > 2:
                chi += (hist[j] - exp) ** 2 / exp
                chi += (hist[j + 1] - exp) ** 2 / exp
                n += 1
        return chi / n if n > 0 else 0.0
    
    chi_head = chi_sq_pov(head_pixels)
    chi_tail = chi_sq_pov(tail_pixels)
    chi_diff = chi_tail - chi_head  # positive → head is flatter → stego
    chi_suspicious = bool(chi_diff > 0.3)
    
    # ===========================================================
    # TEST 3: Run-length analysis (head vs tail)
    # Random data → average run length ≈ 2.0 (geometric distribution).
    # Natural patterns → runs reflect spatial structure → often > 2.0.
    # If head has shorter runs than tail → random data was embedded there.
    # ===========================================================
    def avg_run_length(lsb_arr):
        if len(lsb_arr) < 2:
            return 0.0
        changes = np.where(np.diff(lsb_arr) != 0)[0]
        if len(changes) == 0:
            return float(len(lsb_arr))
        runs = np.diff(np.concatenate([[-1], changes, [len(lsb_arr) - 1]]))
        return float(np.mean(runs))
    
    run_head = avg_run_length(lsb_head)
    run_tail = avg_run_length(lsb_tail)
    run_diff = run_tail - run_head  # positive → head has shorter runs
    run_suspicious = bool(run_diff > 0.08)
    
    # ===========================================================
    # TEST 4: Byte-level LSB entropy (head vs tail)
    # Pack LSBs into bytes and compute Shannon entropy.
    # Random data → entropy ≈ 8, structured data → lower entropy.
    # If head has higher entropy than tail → embedding suspected.
    # ===========================================================
    def lsb_byte_entropy(lsb_arr):
        n_bytes = len(lsb_arr) // 8
        if n_bytes < 10:
            return 0.0
        bits = lsb_arr[:n_bytes * 8].reshape(n_bytes, 8)
        byte_vals = np.packbits(bits, axis=1).flatten()
        counts = np.bincount(byte_vals, minlength=256).astype(np.float64)
        probs = counts / counts.sum()
        probs = probs[probs > 0]
        return float(-np.sum(probs * np.log2(probs)))
    
    ent_head = lsb_byte_entropy(lsb_head)
    ent_tail = lsb_byte_entropy(lsb_tail)
    ent_diff = ent_head - ent_tail  # positive → head is more random
    ent_suspicious = bool(ent_diff > 0.15)
    
    # ===========================================================
    # Combine verdicts
    # ===========================================================
    indicators = 0
    details = []
    
    if delimiter_suspicious:
        indicators += 3  # Definitive evidence — delimiter found in LSB stream
        if payload_readable:
            details.append(
                f"DEFINITIVE: LSB delimiter '<<END>>' found with readable payload — hidden message confirmed"
            )
        else:
            details.append(
                f"STRONG: LSB delimiter pattern '<<END>>' detected in pixel data — hidden data very likely"
            )
    
    if ac_suspicious:
        indicators += 1
        details.append(
            f"LSB autocorrelation lower in header than tail "
            f"(head={ac_head_avg:.4f}, tail={ac_tail_avg:.4f}, diff={ac_diff:.4f})"
        )
    if chi_suspicious:
        indicators += 1
        details.append(
            f"Chi-square (PoV) lower in header — value-pairs equalized "
            f"(head={chi_head:.4f}, tail={chi_tail:.4f}, diff={chi_diff:.4f})"
        )
    if run_suspicious:
        indicators += 1
        details.append(
            f"Shorter LSB runs in header suggest random embedded data "
            f"(head={run_head:.3f}, tail={run_tail:.3f}, diff={run_diff:.3f})"
        )
    if ent_suspicious:
        indicators += 1
        details.append(
            f"Higher byte entropy in header LSBs "
            f"(head={ent_head:.3f} bits, tail={ent_tail:.3f} bits, diff={ent_diff:.3f})"
        )
    
    if indicators >= 3:
        suspicion = "HIGH - Strong indicators of hidden data detected"
    elif indicators >= 2:
        suspicion = "MODERATE - Statistical anomalies suggest possible hidden data"
    elif indicators >= 1:
        suspicion = "LOW-MODERATE - Minor anomalies found, inconclusive"
    else:
        suspicion = "LOW - Image appears natural"
    
    elapsed = time.time() - start
    
    return {
        "analysis": "Differential LSB Steganalysis",
        "image": os.path.basename(image_path),
        "image_dimensions": f"{img.width}x{img.height}",
        "total_pixels": img.width * img.height,
        "total_color_values": total,
        "lsb_distribution": {
            "zeros": zeros,
            "ones": ones,
            "ratio_0_to_1": round(lsb_ratio, 4),
        },
        "delimiter_detection": {
            "delimiter_found": delimiter_found,
            "payload_readable": payload_readable,
            "is_suspicious": delimiter_suspicious,
            "interpretation": "Presence of '<<END>>' delimiter in LSB stream is definitive evidence of LSB steganography",
        },
        "autocorrelation_test": {
            "head_autocorrelation": [round(a, 4) for a in ac_head],
            "tail_autocorrelation": [round(a, 4) for a in ac_tail],
            "head_avg_magnitude": round(ac_head_avg, 4),
            "tail_avg_magnitude": round(ac_tail_avg, 4),
            "difference": round(ac_diff, 4),
            "is_suspicious": ac_suspicious,
            "interpretation": "Lower autocorrelation in header indicates random data disrupting natural spatial LSB patterns",
        },
        "chi_square_test": {
            "head_pov_chi_sq": round(chi_head, 4),
            "tail_pov_chi_sq": round(chi_tail, 4),
            "difference": round(chi_diff, 4),
            "is_suspicious": chi_suspicious,
            "interpretation": "Lower chi-square in header means pixel-value pairs were equalized by LSB embedding",
        },
        "run_length_test": {
            "head_avg_run": round(run_head, 4),
            "tail_avg_run": round(run_tail, 4),
            "difference": round(run_diff, 4),
            "is_suspicious": run_suspicious,
            "interpretation": "Shorter runs in header suggest random data replaced natural spatial correlation",
        },
        "entropy_test": {
            "head_byte_entropy": round(ent_head, 4),
            "tail_byte_entropy": round(ent_tail, 4),
            "difference": round(ent_diff, 4),
            "is_suspicious": ent_suspicious,
            "max_entropy": 8.0,
            "interpretation": "Higher entropy in header indicates random (embedded) data in LSB plane",
        },
        "detection_summary": {
            "tests_positive": indicators,
            "tests_total": 5,
            "positive_indicators": details if details else ["No anomalies detected — image appears natural"],
        },
        "suspicion_level": suspicion,
        "max_hidden_capacity": f"~{total // 8} characters",
        "time_ms": round(elapsed * 1000, 2),
        "forensic_note": "Combines signature-based delimiter detection with differential statistical analysis (head vs tail) for robust LSB steganalysis.",
    }
