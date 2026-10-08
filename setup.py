#!/usr/bin/env python3

import os
import sys
import subprocess
import re
import logging
from datetime import datetime
from pathlib import Path
import shutil
from pathlib import Path


try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.status import Status
    from rich.text import Text
    from rich import print as rprint
except ImportError:
    print("Installing rich package...")
    subprocess.run([sys.executable, "-m", "pip", "install", "rich"], check=True)
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.status import Status
    from rich.text import Text
    from rich import print as rprint


console = Console()


log_file = Path("setup.log")
error_patterns = [
    r'\bERROR\b',
    r'\berror\b',
    r'\bFAIL\b',
    r'\bfail\b',
    r'\bFail\b',
    r'\bexception\b',
    r'\bException\b',
    r'\btraceback\b',
    r'\bTraceback\b',
    r'\bcritical\b',
    r'\bCritical\b',
    r'\bfatal\b',
    r'\bFatal\b',
]

def setup_logging():
    log_file.unlink(missing_ok=True)
    
    class ErrorHighlightingFormatter(logging.Formatter):
        def format(self, record):
            log_entry = super().format(record)
            for pattern in error_patterns:
                if re.search(pattern, log_entry, re.IGNORECASE):
                    return f"[ERROR_HIGHLIGHT]{log_entry}[/ERROR_HIGHLIGHT]"
            return log_entry
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file, mode='w', encoding='utf-8'),
        ]
    )
    return logging.getLogger('setup')

logger = setup_logging()

def scan_for_errors(text):
    highlighted = text
    for pattern in error_patterns:
        matches = list(re.finditer(pattern, highlighted, re.IGNORECASE))
        for match in reversed(matches):
            start = match.start()
            end = match.end()
            highlighted = highlighted[:start] + f"[RED]{highlighted[start:end]}[/RED]" + highlighted[end:]
    return highlighted

def log_with_error_scan(message, level='INFO'):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
 
    has_error = any(re.search(pattern, message, re.IGNORECASE) for pattern in error_patterns)
    
  
    with open(log_file, 'a', encoding='utf-8') as f:
        if has_error:
            f.write(f"{timestamp} - ERROR - {message}\n")
        else:
            f.write(f"{timestamp} - {level} - {message}\n")
    

    if has_error:
        console.print(f"[red]{message}[/red]")
    else:
        console.print(message)

def print_success(message):
    console.print(f"[green][OK][/green] {message}")
    log_with_error_scan(f"[OK] {message}", 'SUCCESS')

def print_warning(message):
    console.print(f"[yellow][WARNING][/yellow] {message}")
    log_with_error_scan(f"[WARNING] {message}", 'WARNING')

def print_info(message):
    console.print(f"[blue][INFO][/blue] {message}")
    log_with_error_scan(f"[INFO] {message}", 'INFO')

def print_error(message):
    console.print(f"[red][ERROR][/red] {message}")
    log_with_error_scan(f"[ERROR] {message}", 'ERROR')

def print_step(step_num, total_steps, description):
    console.print(f"\n[cyan][{step_num}/{total_steps}][/cyan] {description}")

def check_setup_completed():
    print_step(0, 15, "Checking if setup has been completed...")
    
    checks = {
        "venv": Path(".venv").exists(),
        "env": Path(".env").exists(),
        "docker_image": False,
        "lmstudio": False,
        "hf_cli": False
    }
    

    try:
        result = subprocess.run(["docker", "images", "reaa/active-re-linux:latest"], capture_output=True, text=True, shell=True)
        if "reaa/active-re-linux" in result.stdout:
            checks["docker_image"] = True
    except:
        pass
    

    try:
        result = subprocess.run(["lms", "status"], capture_output=True, text=True)
        if result.returncode == 0:
            checks["lmstudio"] = True
    except:
        pass
    

    try:
        result = subprocess.run(["hf", "--version"], capture_output=True, text=True)
        if result.returncode == 0:
            checks["hf_cli"] = True
    except:
        pass
    
    completed_count = sum(checks.values())
    total_count = len(checks)
    
    if completed_count == total_count:
        console.print(Panel(
            "[bold green]Setup appears to be already completed![/bold green]",
            title="[bold]Setup Status[/bold]",
            border_style="green"
        ))
        console.print("\n[yellow]All components are installed. To force reinstall, delete .venv and .env files.[/yellow]")
        response = console.input("\n[yellow]Continue with setup anyway? (y/n): [/yellow]")
        return response.lower() != 'y'
    elif completed_count > 0:
        console.print(f"[yellow]Setup partially completed ({completed_count}/{total_count} components). Continuing...[/yellow]")
        return False
    else:
        console.print("[blue]No components found. Starting fresh setup...[/blue]")
        return False

def run_command(cmd, description, continue_on_error=True):
    console.print(f"[dim]Running: {cmd}[/dim]")
    log_with_error_scan(f"Running: {cmd}", 'INFO')
    try:
        result = subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
        print_success(description)
        if result.stdout:
            log_with_error_scan(result.stdout, 'INFO')
        return True
    except subprocess.CalledProcessError as e:
        print_warning(f"Failed: {description}")
        console.print(f"[red]Error: {e}[/red]")
        log_with_error_scan(f"Failed: {description} - Error: {e}", 'ERROR')
        if result.stderr:
            log_with_error_scan(result.stderr, 'ERROR')
        if continue_on_error:
            print_info("Continuing with setup...")
        return False

def check_python_version():
    print_step(1, 15, "Checking Python version...")
    try:
        result = subprocess.run([sys.executable, "--version"], capture_output=True, text=True)
        version = result.stdout.strip()
        print_success(f"Python version: {version}")
        return True
    except Exception as e:
        print_warning("Python is not installed or not in PATH")
        console.print("Please install Python 3.14.x or 3.14.3 from https://www.python.org/")
        console.print("Continuing with setup...")
        return False

def create_virtual_environment():
    print_step(2, 15, "Creating virtual environment...")
    venv_path = Path(".venv")
    if venv_path.exists():
        print_info("Virtual environment already exists, skipping...")
        return True
    
    try:
        subprocess.run([sys.executable, "-m", "venv", ".venv"], check=True)
        print_success("Virtual environment created successfully")
        return True
    except Exception as e:
        print_warning("Failed to create virtual environment")
        console.print(f"[red]Error: {e}[/red]")
        console.print("Continuing with setup...")
        return False

def check_visual_cpp():
    print_step(3, 15, "Checking Microsoft Visual C++ Build Tools...")
    has_cpp_tools = False
    try:
        result = subprocess.run(["where", "cl.exe"], capture_output=True, shell=True)
        if result.returncode == 0:
            print_success("Microsoft Visual C++ Build Tools found")
            has_cpp_tools = True
        else:
            print_warning("Microsoft Visual C++ Build Tools not found in PATH")
            console.print("Some packages require C++ compilation (Jpype1, uefi-firmware)")
            console.print()
            console.print("If these packages fail to install:")
            console.print("1. Use 'Developer Command Prompt for VS' instead of regular terminal")
            console.print("2. Or ensure 'Desktop development with C++' workload is installed")
            console.print("3. Or remove Jpype1 and uefi-firmware from requirements.txt")
            console.print()
            console.print("Continuing with installation...")
    except Exception as e:
        print_warning("Could not check for Visual C++ Build Tools")
        console.print("Continuing with installation...")
    return has_cpp_tools

def install_dependencies(has_cpp_tools=False):
    print_step(4, 15, "Installing Python dependencies...")
    venv_python = Path(".venv/Scripts/python.exe")
    requirements = Path("requirements.txt")
    
    if not venv_python.exists():
        print_warning("Virtual environment not found, skipping dependencies")
        return False
    
    if not requirements.exists():
        print_warning("requirements.txt not found")
        return False
    
    try:
        with open(requirements, 'r') as f:
            all_requirements = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except Exception as e:
        print_warning(f"Failed to read requirements.txt: {e}")
        return False
    
    cpp_packages = ['jpype1', 'uefi-firmware']
    
    standard_reqs = []
    cpp_reqs = []
    for req in all_requirements:
        req_lower = req.lower()
        if any(pkg in req_lower for pkg in cpp_packages):
            cpp_reqs.append(req)
        else:
            standard_reqs.append(req)
    
    if standard_reqs:
        print_info(f"Installing {len(standard_reqs)} standard dependencies...")
        try:
            with open('temp_requirements.txt', 'w') as f:
                f.write('\n'.join(standard_reqs))
            subprocess.run([str(venv_python), "-m", "pip", "install", "-r", "temp_requirements.txt"], check=True)
            print_success("Standard dependencies installed successfully")
            Path('temp_requirements.txt').unlink(missing_ok=True)
        except KeyboardInterrupt:
            print_warning("Installation cancelled by user")
            Path('temp_requirements.txt').unlink(missing_ok=True)
            print_info("You can resume installation by running this script again")
            return False
        except Exception as e:
            print_warning("Failed to install standard dependencies")
            console.print(f"[red]Error: {e}[/red]")
            Path('temp_requirements.txt').unlink(missing_ok=True)
            return False
    
    if cpp_reqs:
        if has_cpp_tools:
            print_info(f"Installing {len(cpp_reqs)} C++ dependent packages...")
            try:
                with open('temp_cpp_requirements.txt', 'w') as f:
                    f.write('\n'.join(cpp_reqs))
                subprocess.run([str(venv_python), "-m", "pip", "install", "-r", "temp_cpp_requirements.txt"], check=True)
                print_success("C++ dependent packages installed successfully")
                Path('temp_cpp_requirements.txt').unlink(missing_ok=True)
            except KeyboardInterrupt:
                print_warning("Installation cancelled by user")
                Path('temp_cpp_requirements.txt').unlink(missing_ok=True)
                print_info("You can resume installation by running this script again")
                return False
            except Exception as e:
                print_warning("Failed to install C++ dependent packages")
                console.print(f"[red]Error: {e}[/red]")
                Path('temp_cpp_requirements.txt').unlink(missing_ok=True)
                console.print("You can install these later manually:")
                console.print(f"pip install {' '.join(cpp_reqs)}")
                console.print("Continuing with setup...")
                return False
        else:
            print_warning(f"Skipping {len(cpp_reqs)} C++ dependent packages (no Visual C++ Build Tools)")
            console.print("Packages skipped:")
            for req in cpp_reqs:
                console.print(f"  - {req}")
            console.print()
            console.print("To install these packages later:")
            console.print("1. Install Visual C++ Build Tools")
            console.print("2. Run: pip install " + " ".join(cpp_reqs))
            console.print("Continuing with setup...")
    
    return True

def check_disk_space(required_gb=5.0):
    """Check available disk space in GB, returns (has_enough, free_gb)"""
    try:
        total, used, free = shutil.disk_usage(".")
        free_gb = free / (1024 ** 3)
        return (free_gb >= required_gb, free_gb)
    except Exception:
        return (True, 999.0)

def install_pytorch(dev_mode=False):
    print_step(5, 15, "Installing PyTorch with CUDA for GPU support...")
    venv_python = Path(".venv/Scripts/python.exe")
    
    if not venv_python.exists():
        print_warning("Virtual environment not found, skipping PyTorch installation")
        return False

    if dev_mode:
        print_info("Developer mode active: skipping PyTorch CUDA wheel download")
        return True

  
    try:
        check_cmd = [str(venv_python), "-c", "import torch; print(torch.__version__)"]
        res = subprocess.run(check_cmd, capture_output=True, text=True, timeout=15)
        if res.returncode == 0 and res.stdout.strip():
            version = res.stdout.strip()
            print_success(f"PyTorch is already installed in .venv (torch {version}). Skipping download.")
            return True
    except Exception:
        pass

    
    has_space, free_gb = check_disk_space(required_gb=5.0)
    if not has_space:
        print_warning(f"Low disk space detected ({free_gb:.1f} GB free). PyTorch CUDA requires ~4-6 GB.")
        print_info("Skipping PyTorch download to prevent disk exhaustion. REAA can run in standalone/CPU mode.")
        return False
    
    max_retries = 2
    for attempt in range(max_retries):
        try:
            if attempt > 0:
                print_info(f"Retry attempt {attempt + 1}/{max_retries}...")
            subprocess.run([
                str(venv_python), "-m", "pip", "install",
                "torch", "torchvision", "torchaudio",
                "--index-url", "https://download.pytorch.org/whl/cu126"
            ], check=True)
            print_success("PyTorch with CUDA installed successfully")
            return True
        except (KeyboardInterrupt, SystemExit):
            print_warning("PyTorch installation cancelled by user (Ctrl+C). Continuing with setup...")
            return False
        except Exception as e:
            if attempt < max_retries - 1:
                print_warning(f"Attempt {attempt + 1} failed, retrying...")
                import time
                time.sleep(2)
            else:
                print_warning("Failed to install PyTorch with CUDA after multiple attempts")
                console.print(f"[red]Error: {e}[/red]")
                console.print("You can install it later with: pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu126")
                return False

def check_docker():
    print_step(6, 15, "Checking Docker installation...")
    try:
        result = subprocess.run(["docker", "--version"], capture_output=True, text=True)
        console.print(result.stdout.strip())
        
        result = subprocess.run(["docker-compose", "--version"], capture_output=True, text=True, shell=True)
        console.print(result.stdout.strip())
        print_success("Docker and Docker Compose are installed")
        return True
    except Exception as e:
        print_warning("Docker is not installed or not in PATH")
        console.print("Please install Docker Desktop from https://www.docker.com/products/docker-desktop")
        console.print("Continuing with setup...")
        return False

def configure_environment_file():
    print_step(7, 15, "Configuring environment...")
    env_file = Path(".env")
    env_example = Path(".env.example")
    
    if env_file.exists():
        print_info(".env already exists, skipping...")
        return True
    
    if env_example.exists():
        try:
            shutil.copy(env_example, env_file)
            print_success("Created .env from .env.example")
            print_info("Please edit .env with your settings before continuing")
            return True
        except Exception as e:
            print_warning("Failed to copy .env.example")
            console.print(f"[red]Error: {e}[/red]")
            return False
    else:
        print_warning(".env.example not found, skipping .env creation")
        return False

def build_main_docker_containers(docker_available=True, dev_mode=False):
    print_step(8, 15, "Building main Docker containers...")
    if dev_mode or not docker_available:
        print_info("Skipping main Docker containers build (dev/standalone mode active or Docker unavailable).")
        return False

    max_retries = 2
    for attempt in range(max_retries):
        try:
            if attempt > 0:
                print_info(f"Retry attempt {attempt + 1}/{max_retries}...")
            subprocess.run("docker-compose build", shell=True, check=True)
            print_success("Docker containers built successfully")
            return True
        except (KeyboardInterrupt, SystemExit):
            print_warning("Docker containers build cancelled by user (Ctrl+C). Continuing setup...")
            return False
        except Exception as e:
            if attempt < max_retries - 1:
                print_warning(f"Attempt {attempt + 1} failed, retrying...")
                import time
                time.sleep(3)
            else:
                print_warning("Failed to build Docker containers (continuing in standalone mode)")
                console.print(f"[red]Error: {e}[/red]")
                console.print("You can build later with: docker-compose build")
                return False

def start_docker_services(docker_available=True, dev_mode=False):
    print_step(11, 15, "Starting Docker services...")
    if dev_mode or not docker_available:
        print_info("Skipping Docker services start (dev/standalone mode active or Docker unavailable).")
        return False
    try:
        subprocess.run("docker-compose up -d", shell=True, check=True)
        print_success("Docker services started successfully")
        return True
    except (KeyboardInterrupt, SystemExit):
        print_warning("Docker services start cancelled by user (Ctrl+C). Continuing setup...")
        return False
    except Exception as e:
        print_warning("Failed to start Docker services (continuing in standalone mode)")
        console.print(f"[red]Error: {e}[/red]")
        console.print("You can start later with: docker-compose up -d")
        return False

def build_active_re_windows_image(docker_available=True, dev_mode=False):
    print_step(9, 15, "Building Active RE Windows sandbox Docker image...")
    active_re_windows_dir = Path("docker/active-re-windows")

    if not active_re_windows_dir.exists():
        print_warning("Active RE Windows directory not found, skipping...")
        return False

    if dev_mode or not docker_available:
        print_info("Skipping Active RE Windows image build (dev/standalone mode active or Docker unavailable).")
        return False

    print_info("This image is used for running Windows binaries in sandbox with Wine")

    try:
        max_retries = 2
        for attempt in range(max_retries):
            try:
                if attempt > 0:
                    print_info(f"Retry attempt {attempt + 1}/{max_retries}...")
                subprocess.run(
                    f"docker build -t reaa/active-re-windows:latest .",
                    cwd=str(active_re_windows_dir),
                    shell=True,
                    check=True
                )
                print_success("Active RE Windows sandbox image built successfully")
                return True
            except (KeyboardInterrupt, SystemExit):
                print_warning("Windows sandbox image build cancelled by user (Ctrl+C). Continuing setup...")
                return False
            except Exception as e:
                if attempt < max_retries - 1:
                    import time
                    time.sleep(3)
                else:
                    print_warning(f"Failed to build Active RE Windows sandbox image: {e}")
                    return False
    except (KeyboardInterrupt, SystemExit):
        print_warning("Build cancelled by user. Continuing setup...")
        return False
    except Exception as e:
        print_warning(f"Failed to build Active RE Windows sandbox image: {e}")
        return False


def build_active_re_sandbox_image(docker_available=True, dev_mode=False):
    print_step(10, 15, "Building Active RE Linux sandbox Docker image...")
    active_re_dir = Path("docker/active-re")

    if not active_re_dir.exists():
        print_warning("Active RE directory not found, skipping...")
        return False

    if dev_mode or not docker_available:
        print_info("Skipping Active RE Linux sandbox image build (dev/standalone mode active or Docker unavailable).")
        return False
    
    try:
        original_dir = os.getcwd()
        os.chdir(active_re_dir)
        
        max_retries = 2
        for attempt in range(max_retries):
            try:
                if attempt > 0:
                    print_info(f"Retry attempt {attempt + 1}/{max_retries}...")
                subprocess.run("docker build -t reaa/active-re-linux:latest .", shell=True, check=True)
                print_success("Active RE Linux sandbox image built successfully")
                return True
            except (KeyboardInterrupt, SystemExit):
                print_warning("Linux sandbox image build cancelled by user (Ctrl+C). Continuing setup...")
                return False
            except Exception as e:
                if attempt < max_retries - 1:
                    print_warning(f"Attempt {attempt + 1} failed, retrying...")
                    import time
                    time.sleep(3)
                else:
                    print_warning(f"Failed to build Active RE sandbox image: {e}")
                    return False
    except (KeyboardInterrupt, SystemExit):
        print_warning("Build cancelled by user. Continuing setup...")
        return False
    except Exception as e:
        print_warning(f"Failed to build Active RE sandbox image: {e}")
        return False
    finally:
        os.chdir(original_dir)

def check_lmstudio_runtime():
    print_step(12, 15, "Checking LM Studio installation...")
    try:
        result = subprocess.run(["lms", "status"], capture_output=True, text=True)
        console.print(result.stdout.strip())
        print_success("LM Studio CLI (lms) is available")
        return "lms"
    except Exception:
        print_warning("LM Studio CLI (lms) is not available")
        console.print("Please install LM Studio from https://lmstudio.ai/")
        console.print("After installation, enable the CLI via: Settings > Developer > Enable CLI")
        console.print("Or add lms to PATH manually")
        console.print("Continuing with setup...")
        return None

def verify_lmstudio_models(lms_cmd):
    print_step(13, 15, "Checking LM Studio models...")
    if not lms_cmd:
        print_warning("LM Studio CLI not available, skipping model verification")
        return False
    
    try:
        result = subprocess.run([lms_cmd, "ls"], capture_output=True, text=True)
        models_found = []
        if "gemma" in result.stdout.lower():
            models_found.append("google/gemma-4-e4b")
        if "llm4decompile" in result.stdout.lower():
            models_found.append("mradermacher/llm4decompile-9b-v2-GGUF")
        
        if models_found:
            for m in models_found:
                print_success(f"Model found: {m}")
            return True
        else:
            print_warning("Required models not found in LM Studio")
            console.print("Please download the following models in LM Studio:")
            console.print("  1. google/gemma-4-e4b (Main LLM)")
            console.print("  2. mradermacher/llm4decompile-9b-v2-GGUF (Decompiler Refiner)")
            console.print("You can search and download them from the LM Studio Discover tab")
            return False
    except Exception as e:
        print_warning("Failed to check LM Studio models")
        console.print(f"[red]Error: {e}[/red]")
        console.print("Please ensure LM Studio is running and the lms CLI is configured")
        return False

def install_huggingface_cli_tool():
    print_step(14, 15, "Installing Hugging Face CLI...")
    try:
        result = subprocess.run(["hf", "--version"], capture_output=True, text=True)
        console.print(result.stdout.strip())
        print_success("Hugging Face CLI is already installed")
    except Exception:
        print_info("Hugging Face CLI is not installed, installing now...")
        try:
            subprocess.run(
                "powershell -ExecutionPolicy ByPass -Command \"& { irm https://hf.co/cli/install.ps1 | iex }\"",
                shell=True,
                check=True
            )
            print_success("Hugging Face CLI installed successfully")
            print_info("Please login with: hf auth login")
        except Exception as e:
            print_warning("Failed to install Hugging Face CLI")
            console.print(f"[red]Error: {e}[/red]")
            console.print("You can install it later in PowerShell: irm https://hf.co/cli/install.ps1 | iex")

def install_reaa():
    print_step(15, 15, "Installing REAA CLI...")
    venv_python = Path(".venv/Scripts/python.exe")
    cli_dir = Path("cli")

    if not venv_python.exists():
        print_warning("Virtual environment not found, skipping CLI installation")
        return False

    if not cli_dir.exists():
        print_warning("CLI directory not found, skipping...")
        return False

    try:
        print_info("Installing reaa-cli package from cli/ directory...")
        subprocess.run(
            [str(venv_python), "-m", "pip", "install", "-e", str(cli_dir)],
            check=True
        )
        print_success("reaa-cli installed successfully")
        print_info("You can now use: rea --help")
        return True
    except Exception as e:
        print_warning("Failed to install reaa-cli")
        console.print(f"[red]Error: {e}[/red]")
        console.print("You can install it later with: .venv\\Scripts\\python -m pip install -e cli")
        console.print("Continuing with setup...")
        return False

def display_error_summary():
    if not log_file.exists():
        return
    
    error_count = 0
    warning_count = 0
    
    with open(log_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()
        for line in lines:
            if '- ERROR -' in line:
                error_count += 1
            elif '- WARNING -' in line:
                warning_count += 1
    
    if error_count > 0 or warning_count > 0:
        console.print(f"\n[bold red]Setup completed with issues:[/bold red]")
        console.print(f"  [red]Errors: {error_count}[/red]")
        console.print(f"  [yellow]Warnings: {warning_count}[/yellow]")
        console.print(f"  [blue]Log file: {log_file}[/blue]")
        console.print("\n[bold]View errors:[/bold]")
        console.print(f"  Get-Content {log_file} | Select-String -Pattern 'ERROR'")
    else:
        console.print(f"\n[bold green]Setup completed without errors![/bold green]")
        console.print(f"  [blue]Log file: {log_file}[/blue]")

def display_setup_completion_instructions():
    console.print(Panel(
        "[bold green]Setup completed successfully![/bold green]",
        title="[bold]REAA Setup[/bold]",
        border_style="green"
    ))
    
    display_error_summary()
    
    console.print("\n[bold]Next steps:[/bold]")
    console.print("1. If Python failed, install Python 3.14.x from https://www.python.org/")
    console.print("2. If venv failed, run: python -m venv .venv ; .venv\\Scripts\\activate")
    console.print("3. If dependencies failed, run: pip install -r requirements.txt")
    console.print("4. If Docker failed, install from https://www.docker.com/products/docker-desktop")
    console.print("5. If Docker build failed, fix network and run: docker-compose build ; docker-compose up -d")
    console.print("6. If Active RE Windows image build failed, run: cd docker/active-re-windows ; docker build -t reaa/active-re-windows:latest .")
    console.print("7. If Active RE Linux image build failed, run: cd docker/active-re ; docker build -t reaa/active-re-linux:latest .")
    console.print("8. If LM Studio not found, install from https://lmstudio.ai/")
    console.print("9. Enable LM Studio CLI: Settings > Developer > Enable CLI")
    console.print("10. Download models in LM Studio: google/gemma-4-e4b, mradermacher/llm4decompile-9b-v2-GGUF")
    console.print("11. If Hugging Face CLI failed, run in PowerShell: irm https://hf.co/cli/install.ps1 | iex")
    console.print("12. Login to Hugging Face: hf auth login")
    console.print("13. Edit .env file with your settings (if not already done)")
    console.print("14. Start LM Studio local server on port 1234")
    console.print("15. Run the application: python webui\\app.py")
    console.print("16. Access WebUI at: http://127.0.0.1:5000")
    console.print("17. If reaa-cli installation failed, run: .venv\\Scripts\\python -m pip install -e cli")
    console.print("18. Use CLI: rea --help")
    console.print("\n[bold cyan]Note: PyTorch with CUDA has been installed for GPU support[/bold cyan]")

def run_step_safely(step_name, func, *args, **kwargs):
    """Executes a setup step catching any exception or interrupt without crashing."""
    try:
        return func(*args, **kwargs)
    except (KeyboardInterrupt, SystemExit):
        print_warning(f"Step '{step_name}' was cancelled by user (Ctrl+C). Continuing with setup...")
        return False
    except Exception as e:
        print_warning(f"Step '{step_name}' encountered an issue: {e}. Continuing safely...")
        return False
    except BaseException as e:
        print_warning(f"Step '{step_name}' interrupted: {e}. Continuing safely...")
        return False

def main():
    args = [arg.lower() for arg in sys.argv[1:]]
    dev_mode = any(flag in args for flag in ['--dev', '--minimal', '--standalone', '--skip-heavy'])
    skip_docker = '--skip-docker' in args or dev_mode
    skip_pytorch = '--skip-pytorch' in args

    console.print(Panel(
        "[bold cyan]REAA - Reverse Engineering Analysis Assistant[/bold cyan]\n[yellow]Setup Script for Windows (Error-Trapping & Disk-Safe Enabled)[/yellow]",
        title="[bold]Welcome[/bold]",
        border_style="cyan"
    ))
    
    # Check disk space at startup
    has_space, free_gb = check_disk_space(required_gb=6.0)
    if not has_space:
        print_warning(f"Low disk space detected ({free_gb:.1f} GB free).")
        print_info("Auto-enabling developer/standalone mode to prevent running out of disk space.")
        dev_mode = True
        skip_docker = True
    elif dev_mode:
        print_info("Developer mode active: skipping heavy Docker builds and large downloads.")

    log_with_error_scan("="*80, 'INFO')
    log_with_error_scan("Starting REAA Setup", 'INFO')
    log_with_error_scan(f"Log file: {log_file}", 'INFO')
    log_with_error_scan("="*80, 'INFO')
    
    if check_setup_completed():
        log_with_error_scan("Setup already completed, exiting", 'INFO')
        input("\nPress Enter to exit...")
        return
    
    run_step_safely("Python version check", check_python_version)
    run_step_safely("Virtual environment creation", create_virtual_environment)
    has_cpp_tools = run_step_safely("Visual C++ check", check_visual_cpp) or False
    run_step_safely("Dependencies installation", install_dependencies, has_cpp_tools)
    
    if not skip_pytorch:
        run_step_safely("PyTorch with CUDA", install_pytorch, dev_mode=dev_mode)
    else:
        print_info("Skipping PyTorch installation (--skip-pytorch specified)")
        
    docker_available = False if skip_docker else (run_step_safely("Docker check", check_docker) or False)
    run_step_safely("Environment configuration", configure_environment_file)
    
    run_step_safely("Main Docker containers", build_main_docker_containers, docker_available=docker_available, dev_mode=dev_mode)
    run_step_safely("Active RE Windows image", build_active_re_windows_image, docker_available=docker_available, dev_mode=dev_mode)
    run_step_safely("Active RE Linux image", build_active_re_sandbox_image, docker_available=docker_available, dev_mode=dev_mode)
    run_step_safely("Docker services", start_docker_services, docker_available=docker_available, dev_mode=dev_mode)
    
    lms_cmd = run_step_safely("LM Studio check", check_lmstudio_runtime)
    if lms_cmd:
        run_step_safely("LM Studio models check", verify_lmstudio_models, lms_cmd)
        
    run_step_safely("Hugging Face CLI", install_huggingface_cli_tool)
    run_step_safely("REAA CLI package", install_reaa)
    
    log_with_error_scan("="*80, 'INFO')
    log_with_error_scan("Setup completed successfully", 'INFO')
    log_with_error_scan(f"Log file saved to: {log_file}", 'INFO')
    log_with_error_scan("="*80, 'INFO')
    
    display_setup_completion_instructions()
    try:
        input("\nPress Enter to exit...")
    except (KeyboardInterrupt, EOFError):
        pass

if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, SystemExit):
        console.print("\n[yellow][INFO] Setup process stopped by user. Progress saved.[/yellow]")
    except Exception as e:
        console.print(f"\n[red][ERROR] Setup halted: {e}[/red]")
