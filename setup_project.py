import os
from pathlib import Path

# The Architecture Blueprint
structure = {
    "cyprolib": [
        "__init__.py",
        "core/__init__.py", "core/session.py", "core/db.py",
        "net/__init__.py", "net/scanner.py", "net/raw.py", "net/utils.py",
        "vuln/__init__.py", "vuln/web.py", "vuln/headers.py",
        "ai/__init__.py", "ai/agent.py",
        "report/__init__.py", "report/generator.py",
        "cli/__init__.py", "cli/main.py"
    ],
    "tests": ["__init__.py", "test_scanner.py"],
}

def create_framework():
    print("🚀 Initializing CyProLib Framework Structure...")
    
    for folder, files in structure.items():
        # Create Main Folder
        Path(folder).mkdir(exist_ok=True)
        print(f"📁 Created: {folder}/")
        
        for file in files:
            path = Path(folder) / file
            # Create subdirectories if needed (e.g., core/session.py)
            path.parent.mkdir(parents=True, exist_ok=True)
            
            # Create empty file if it doesn't exist
            if not path.exists():
                path.touch()
                print(f"   📄 Created: {path}")
            else:
                print(f"   ⚠️  Exists: {path}")

    # Create Root Files
    Path("README.md").write_text("# CyProLib\nThe Unified Python Cybersecurity Framework.")
    print("📄 Created: README.md")
    
    print("\n✅ CyProLib structure is ready! Next steps:")
    print("1. Paste the 'pyproject.toml' content I gave you.")
    print("2. Run 'pip install -e .' to install it in editable mode.")

if __name__ == "__main__":
    create_framework()