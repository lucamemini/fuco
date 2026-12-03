#!/usr/bin/env python3
"""
Test per verificare il cambio password via API

Usage:
    python test/test_change_password.py <username> <current_password> <new_password> <base_url>

Esempio:
    python test/test_change_password.py lmemini oldpass123 newpass456 http://localhost:5000
"""

import sys
import requests
import json


def test_change_password(username, current_password, new_password, base_url='http://localhost:5000'):
    """
    Test endpoint di cambio password
    
    Args:
        username: Username Cortex
        current_password: Password attuale
        new_password: Nuova password
        base_url: URL base del server FUCO (default: http://localhost:5000)
    """
    
    print(f"\n{'='*60}")
    print(f"Test: Cambio Password Endpoint")
    print(f"{'='*60}\n")
    
    # 1. Login per ottenere sessione
    print(f"[1/3] Effettuando login con username: {username}")
    login_url = f"{base_url}/api/auth/login"
    login_data = {
        "username": username,
        "password": current_password
    }
    
    try:
        response = requests.post(login_url, json=login_data, timeout=10)
        response.raise_for_status()
        login_result = response.json()
        
        if login_result.get('success'):
            print(f"✓ Login successful")
        else:
            print(f"✗ Login failed: {login_result.get('error')}")
            return False
    except Exception as e:
        print(f"✗ Login error: {e}")
        return False
    
    # 2. Cambio password
    print(f"\n[2/3] Inviando richiesta di cambio password")
    change_password_url = f"{base_url}/api/auth/change-password"
    change_password_data = {
        "current_password": current_password,
        "new_password": new_password,
        "confirm_password": new_password
    }
    
    try:
        response = requests.post(
            change_password_url,
            json=change_password_data,
            timeout=10
        )
        response.raise_for_status()
        result = response.json()
        
        if result.get('success'):
            print(f"✓ Password changed successfully")
        else:
            print(f"✗ Password change failed: {result.get('error')}")
            return False
    except Exception as e:
        print(f"✗ Password change error: {e}")
        return False
    
    # 3. Verifica che il login con la vecchia password non funzioni più
    print(f"\n[3/3] Verifica che la vecchia password non funzioni più")
    old_login_data = {
        "username": username,
        "password": current_password
    }
    
    try:
        response = requests.post(login_url, json=old_login_data, timeout=10)
        result = response.json()
        
        if not result.get('success'):
            print(f"✓ Old password correctly rejected")
            print(f"\n{'='*60}")
            print(f"✓ TUTTI I TEST PASSATI!")
            print(f"{'='*60}\n")
            return True
        else:
            print(f"✗ Old password still works (should have failed)")
            return False
    except Exception as e:
        print(f"✗ Verification error: {e}")
        return False


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python test_change_password.py <username> <current_password> <new_password> [base_url]")
        print("Example: python test_change_password.py lmemini oldpass123 newpass456 http://localhost:5000")
        sys.exit(1)
    
    username = sys.argv[1]
    current_password = sys.argv[2]
    new_password = sys.argv[3]
    base_url = sys.argv[4] if len(sys.argv) > 4 else 'http://localhost:5000'
    
    success = test_change_password(username, current_password, new_password, base_url)
    sys.exit(0 if success else 1)
