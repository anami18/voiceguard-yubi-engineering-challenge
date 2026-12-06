from voiceguard.utils.masking import luhn_valid, mask_text, sanitize_text


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("123")


def test_valid_card_masked_with_last4_only():
    out, f = mask_text("card 4111 1111 1111 1111 ok")
    assert "4111 1111" not in out and "[CARD:****1111]" in out and f == ["CARD"]


def test_non_luhn_number_not_treated_as_card():
    out, f = mask_text("reference 4111 1111 1111 1112")
    assert "CARD" not in f


def test_otp_cvv_masked_even_with_filler_words():
    for t in ("Your OTP is 482913", "the one time password and it is 215674", "CVV: 123", "password is 99887766"):
        out, f = mask_text(t)
        assert "SECRET" in f and not any(ch.isdigit() for ch in out.split("[")[0][-3:]) or "[SECRET" in out
        assert "482913" not in out and "215674" not in out and "99887766" not in out


def test_aadhaar_pan_phone_email():
    out, f = mask_text("aadhaar 2345 6789 0123 pan ABCDE1234F call 9876543210 mail a.b@example.com")
    assert set(f) >= {"AADHAAR", "PAN", "PHONE", "EMAIL"}
    for raw in ("2345 6789 0123", "ABCDE1234F", "9876543210", "a.b@example.com"):
        assert raw not in out


def test_clean_text_untouched():
    assert mask_text("The due date is the 5th of May, amount Rs. 4,500.") == ("The due date is the 5th of May, amount Rs. 4,500.", [])


def test_sanitize_removes_control_zero_width_and_normalises():
    assert sanitize_text("gua\u200brantee\x00 re\ufeffturns") == "guarantee returns"
    assert sanitize_text("\uff27\uff55\uff41\uff52\uff41\uff4e\uff54\uff45\uff45") == "Guarantee"       # full-width evasion
    assert sanitize_text("it\u2019s") == "it's"
