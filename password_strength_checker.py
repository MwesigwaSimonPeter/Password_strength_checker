"""
ADVANCED PASSWORD STRENGTH CHECKER
Cybersecurity-Level Implementation

Uses:
- OOP (Object-Oriented Programming)
- SOLID principles (SRP, OCP, DIP)
- Entropy calculation (information theory)
- Crack time estimation (security metrics)
- Pattern detection (common passwords, keyboard patterns, sequences)
- CLI + GUI (two interfaces, same business logic)
- Dynamic progress bar (color‑coded by strength)

Author: Learning Developer
Date: 2024
"""

from dataclasses import dataclass, field
from typing import List, Callable, Optional, Tuple
import re
import math
import tkinter as tk
from tkinter import ttk, messagebox


# ===================================================
# CONSTANTS & CONFIGURATION
# ===================================================

# Common weak passwords database (would be larger in production)
COMMON_PASSWORDS = {
    'password', '123456', '12345678', '1234', 'qwerty', '12345', 
    'dragon', 'baseball', 'football', 'letmein', 'monkey', 'abc123',
    'mustang', 'access', 'shadow', 'master', 'michael', 'superman',
    '696969', '123123', 'batman', 'trustno1', 'welcome', 'admin',
    'login', 'password1', 'qwerty123', 'iloveyou', 'princess', 'password123',
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'passw0rd', 'admin123', 'root'
}

# Keyboard patterns for detection
KEYBOARD_PATTERNS = [
    'qwerty', 'asdfgh', 'zxcvbn', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
    'qwertz', 'azerty', 'qwertyui', 'wertyui', 'ertyuio', 'rtyuiop',
    'tyuiop', 'yuio', 'uiop', 'asdf', 'sdfg', 'dfgh', 'fghj', 'ghjk',
    'hjkl', 'zxcv', 'xcvb', 'cvbn', 'vbnm', 'qaz', 'wsx', 'edc', 'rfv',
    'tgb', 'yhn', 'ujm', 'ik', 'ol'
]

# Sequential patterns
SEQUENTIAL_PATTERNS = [
    '123', '234', '345', '456', '567', '678', '789', '890',
    'abc', 'bcd', 'cde', 'def', 'efg', 'fgh', 'ghi', 'hij',
    'ijk', 'jkl', 'klm', 'lmn', 'mno', 'nop', 'opq', 'pqr',
    'qrs', 'rst', 'stu', 'tuv', 'uvw', 'vwx', 'wxy', 'xyz',
    'ABC', 'BCD', 'CDE', 'DEF', 'EFG', 'FGH', 'GHI', 'HIJ',
    'IJK', 'JKL', 'KLM', 'LMN', 'MNO', 'NOP', 'OPQ', 'PQR',
    'QRS', 'RST', 'STU', 'TUV', 'UVW', 'VWX', 'WXY', 'XYZ'
]

# Character set definitions
CHAR_SETS = {
    'lowercase': (26, r'[a-z]'),
    'uppercase': (26, r'[A-Z]'),
    'digits': (10, r'[0-9]'),
    'special': (32, r'[!@#$%^&*(),.?":{}|<>~`_\-+=;]')
}

# Entropy thresholds for strength classification
ENTROPY_THRESHOLDS = {
    'very_weak': 28,
    'weak': 36,
    'moderate': 60,
    'strong': 128
}

# Crack time estimation (guesses per second for modern hardware)
GUESSES_PER_SECOND = 10_000_000_000  # 10 billion guesses/sec


# ===================================================
# VALIDATION HELPERS
# ===================================================

def validate_password(pwd: str) -> str:
    """
    Validate password input.
    
    Args:
        pwd: Raw password string
        
    Returns:
        Cleaned password string
        
    Raises:
        ValueError: If password is empty
    """
    pwd = pwd.strip()
    
    if not pwd:
        raise ValueError("Password cannot be empty.")
    
    return pwd


# ===================================================
# DOMAIN MODELS
# ===================================================

@dataclass(frozen=True)
class Password:
    """
    Immutable password value object.
    
    Represents a password in the domain. Being frozen (immutable)
    ensures it cannot be changed after creation, which is good for
    security and prevents accidental modifications.
    
    Attributes:
        value: The actual password string
    """
    value: str
    
    def __post_init__(self):
        """Validate after initialization."""
        if not isinstance(self.value, str):
            raise TypeError("Password must be a string")
    
    @property
    def length(self) -> int:
        """Get password length."""
        return len(self.value)
    
    def __str__(self) -> str:
        """Mask password for display."""
        return '*' * self.length


@dataclass
class SecurityReport:
    """
    Comprehensive security analysis report.
    
    This class follows SRP - it only stores analysis results.
    
    Attributes:
        password: The analyzed password
        strength: Strength classification
        entropy: Entropy score in bits
        crack_time: Human-readable crack time estimate
        crack_time_seconds: Crack time in seconds
        charset_size: Size of character set used
        passed_checks: List of passed security checks
        failed_checks: List of failed security checks with messages
        suggestions: List of improvement suggestions
    """
    password: Password
    strength: str = "Not Analyzed"
    entropy: float = 0.0
    crack_time: str = "Unknown"
    crack_time_seconds: float = 0.0
    charset_size: int = 0
    passed_checks: List[str] = field(default_factory=list)
    failed_checks: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)
    
    def add_passed_check(self, check_name: str) -> None:
        """Add a security check that passed."""
        self.passed_checks.append(check_name)
    
    def add_failed_check(self, check_name: str, message: str) -> None:
        """Add a security check that failed with message."""
        self.failed_checks.append(f"{check_name}: {message}")
        self.suggestions.append(message)
    
    def is_secure(self) -> bool:
        """Determine if password is considered secure."""
        return self.strength in ["Strong", "Very Strong"]
    
    def get_summary(self) -> str:
        """Get a text summary of the report."""
        lines = []
        lines.append("=" * 50)
        lines.append("ADVANCED PASSWORD SECURITY ANALYSIS")
        lines.append("=" * 50)
        lines.append(f"Password: {self.password}")
        lines.append(f"Length: {self.password.length} characters")
        lines.append(f"Character Set Size: {self.charset_size}")
        lines.append(f"Entropy: {self.entropy} bits")
        lines.append(f"Strength: {self.strength}")
        lines.append(f"Estimated Crack Time: {self.crack_time}")
        lines.append("-" * 50)
        
        if self.passed_checks:
            lines.append("\n✅ PASSED SECURITY CHECKS:")
            for check in self.passed_checks:
                lines.append(f"  • {check}")
        
        if self.failed_checks:
            lines.append("\n❌ FAILED SECURITY CHECKS:")
            for check in self.failed_checks:
                lines.append(f"  • {check}")
        
        if self.suggestions:
            lines.append("\n💡 IMPROVEMENT SUGGESTIONS:")
            for i, suggestion in enumerate(self.suggestions, 1):
                lines.append(f"  {i}. {suggestion}")
        
        lines.append("\n" + "=" * 50)
        return "\n".join(lines)


# ===================================================
# BUSINESS LOGIC - PASSWORD ANALYZER (SRP)
# ===================================================

class PasswordAnalyzer:
    """
    Core password analysis engine.
    
    This class follows SRP - its only responsibility is analyzing
    password characteristics and calculating security metrics.
    
    Attributes:
        password: The password to analyze
    """
    
    def __init__(self, password: Password):
        self.password = password
    
    def calculate_charset_size(self) -> int:
        """
        Calculate the size of character set used in password.
        
        Returns:
            Number of possible characters per position
        """
        size = 0
        value = self.password.value
        
        for char_set, (chars, pattern) in CHAR_SETS.items():
            if re.search(pattern, value):
                size += chars
        
        return size
    
    def calculate_entropy(self) -> float:
        """
        Calculate password entropy using Shannon's formula.
        
        Entropy = length * log2(charset_size)
        Higher entropy = more randomness = stronger password
        
        Returns:
            Entropy in bits (rounded to 2 decimal places)
        """
        charset_size = self.calculate_charset_size()
        
        if charset_size == 0:
            return 0.0
        
        entropy = self.password.length * math.log2(charset_size)
        return round(entropy, 2)
    
    def estimate_crack_time(self, entropy: float) -> Tuple[str, float]:
        """
        Estimate time to crack password based on entropy.
        
        Uses Moore's law adjusted guessing speed (10 billion guesses/sec).
        
        Args:
            entropy: Password entropy in bits
            
        Returns:
            Tuple of (human_readable_time, seconds)
        """
        combinations = 2 ** entropy
        seconds = combinations / GUESSES_PER_SECOND
        
        if seconds < 1:
            return "Instant", seconds
        elif seconds < 60:
            return f"{int(seconds)} seconds", seconds
        elif seconds < 3600:
            return f"{int(seconds / 60)} minutes", seconds
        elif seconds < 86400:
            return f"{int(seconds / 3600)} hours", seconds
        elif seconds < 31536000:
            return f"{int(seconds / 86400)} days", seconds
        elif seconds < 31536000 * 100:
            return f"{int(seconds / 31536000)} years", seconds
        else:
            return "Centuries", seconds
    
    def classify_strength(self, entropy: float) -> str:
        """
        Classify password strength based on entropy.
        
        Args:
            entropy: Password entropy in bits
            
        Returns:
            Strength classification
        """
        if entropy < ENTROPY_THRESHOLDS['very_weak']:
            return "Very Weak"
        elif entropy < ENTROPY_THRESHOLDS['weak']:
            return "Weak"
        elif entropy < ENTROPY_THRESHOLDS['moderate']:
            return "Moderate"
        elif entropy < ENTROPY_THRESHOLDS['strong']:
            return "Strong"
        else:
            return "Very Strong"
    
    def analyze(self) -> SecurityReport:
        """
        Perform complete password analysis.
        
        Returns:
            SecurityReport with all analysis results
        """
        charset_size = self.calculate_charset_size()
        entropy = self.calculate_entropy()
        crack_time_str, crack_time_sec = self.estimate_crack_time(entropy)
        strength = self.classify_strength(entropy)
        
        report = SecurityReport(
            password=self.password,
            strength=strength,
            entropy=entropy,
            crack_time=crack_time_str,
            crack_time_seconds=crack_time_sec,
            charset_size=charset_size
        )
        
        # Basic security checks
        if self.password.length >= 12:
            report.add_passed_check("Length (12+ characters)")
        elif self.password.length >= 8:
            report.add_passed_check("Length (8+ characters)")
            report.add_failed_check("Length", "Use 12+ characters for better security")
        else:
            report.add_failed_check("Length", f"Too short ({self.password.length}/8 chars)")
        
        # Character variety checks
        value = self.password.value
        if re.search(r'[a-z]', value):
            report.add_passed_check("Contains lowercase letters")
        else:
            report.add_failed_check("Lowercase", "Add lowercase letters (a-z)")
        
        if re.search(r'[A-Z]', value):
            report.add_passed_check("Contains uppercase letters")
        else:
            report.add_failed_check("Uppercase", "Add uppercase letters (A-Z)")
        
        if re.search(r'[0-9]', value):
            report.add_passed_check("Contains numbers")
        else:
            report.add_failed_check("Numbers", "Add numbers (0-9)")
        
        if re.search(r'[!@#$%^&*(),.?":{}|<>~`_\-+=;]', value):
            report.add_passed_check("Contains special characters")
        else:
            report.add_failed_check("Special Characters", "Add special characters (!@#$%^&*)")
        
        return report


# ===================================================
# SECURITY RULES (OCP - Open for Extension)
# ===================================================

# Type for a security rule function
SecurityRule = Callable[[str], Optional[str]]


def detect_common_passwords(pwd: str) -> Optional[str]:
    """
    Rule: Check if password is in common passwords list.
    
    Args:
        pwd: Password to check
        
    Returns:
        Warning message if common, None otherwise
    """
    if pwd.lower() in COMMON_PASSWORDS:
        return "⚠ This is a commonly used password - easily guessed"
    return None


def detect_keyboard_patterns(pwd: str) -> Optional[str]:
    """
    Rule: Detect keyboard patterns (qwerty, asdf, etc.).
    
    Args:
        pwd: Password to check
        
    Returns:
        Warning message if pattern detected, None otherwise
    """
    pwd_lower = pwd.lower()
    for pattern in KEYBOARD_PATTERNS:
        if pattern in pwd_lower:
            return f"⚠ Keyboard pattern detected: '{pattern}'"
    return None


def detect_sequential_characters(pwd: str) -> Optional[str]:
    """
    Rule: Detect sequential characters (abc, 123, etc.).
    
    Args:
        pwd: Password to check
        
    Returns:
        Warning message if sequence detected, None otherwise
    """
    pwd_lower = pwd.lower()
    for pattern in SEQUENTIAL_PATTERNS:
        if pattern in pwd_lower:
            return f"⚠ Sequential pattern detected: '{pattern}'"
    return None


def detect_repeated_characters(pwd: str) -> Optional[str]:
    """
    Rule: Detect repeated characters (aaa, 111, etc.).
    
    Args:
        pwd: Password to check
        
    Returns:
        Warning message if repeats detected, None otherwise
    """
    for i in range(len(pwd) - 2):
        if pwd[i] == pwd[i+1] == pwd[i+2]:
            return f"⚠ Repeated character pattern: '{pwd[i]*3}'"
    return None


def detect_personal_info(pwd: str) -> Optional[str]:
    """
    Rule: Detect potential personal information patterns.
    
    Args:
        pwd: Password to check
        
    Returns:
        Warning message if patterns detected, None otherwise
    """
    # Check for dates (years)
    years = [str(y) for y in range(1950, 2030)]
    for year in years:
        if year in pwd:
            return "⚠ Contains year - easily guessed"
    
    # Check for common names
    common_names = ['john', 'jane', 'mike', 'sarah', 'david', 'lisa', 'robert', 'anna']
    if any(name in pwd.lower() for name in common_names):
        return "⚠ Contains common name"
    
    return None


# ===================================================
# PASSWORD MANAGER SERVICE (SRP)
# ===================================================

class PasswordManager:
    """
    Main service for password security analysis.
    
    This class follows SRP - it coordinates the analysis process
    and applies security rules. It depends on abstractions
    (Analyzer, Rules) not concrete implementations (DIP).
    """
    
    def __init__(self):
        """Initialize with empty state."""
        self._current_password: Optional[Password] = None
        self._rules: List[SecurityRule] = []
    
    def add_rule(self, rule: SecurityRule) -> None:
        """
        Add a security rule.
        
        This follows OCP - new rules can be added without
        modifying this class.
        
        Args:
            rule: Security rule function
        """
        self._rules.append(rule)
    
    def analyze(self, pwd: str) -> SecurityReport:
        """
        Analyze password security.
        
        Args:
            pwd: Raw password string
            
        Returns:
            Complete security report
            
        Raises:
            ValueError: If password is invalid
        """
        # Validate input
        pwd = validate_password(pwd)
        
        # Create domain object
        self._current_password = Password(pwd)
        
        # Perform core analysis
        analyzer = PasswordAnalyzer(self._current_password)
        report = analyzer.analyze()
        
        # Apply security rules (OCP in action)
        for rule in self._rules:
            warning = rule(pwd)
            if warning:
                # Extract readable rule name
                rule_name = rule.__name__.replace('detect_', '').replace('_', ' ').title()
                report.add_failed_check(rule_name, warning)
        
        return report
    
    def get_current_password(self) -> Optional[Password]:
        """Get the currently analyzed password."""
        return self._current_password


# ===================================================
# COMMAND LINE INTERFACE (CLI) - SRP
# ===================================================

class ConsoleApp:
    """
    Command-line interface for password checking.
    
    This class follows SRP - it only handles CLI presentation.
    It depends on PasswordManager abstraction (DIP).
    """
    
    # ANSI color codes for terminal output
    COLORS = {
        'red': '\033[91m',
        'green': '\033[92m',
        'yellow': '\033[93m',
        'blue': '\033[94m',
        'purple': '\033[95m',
        'cyan': '\033[96m',
        'bold': '\033[1m',
        'reset': '\033[0m'
    }
    
    def __init__(self, manager: PasswordManager):
        """
        Initialize CLI with password manager.
        
        Args:
            manager: PasswordManager instance
        """
        self.manager = manager
    
    def _color(self, text: str, color: str) -> str:
        """Apply color to text."""
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"
    
    def _print_header(self, text: str) -> None:
        """Print formatted header."""
        print("\n" + self._color("=" * 60, 'cyan'))
        print(self._color(f"  {text}", 'bold'))
        print(self._color("=" * 60, 'cyan'))
    
    def _print_section(self, text: str) -> None:
        """Print section header."""
        print("\n" + self._color(f"▶ {text}", 'yellow'))
    
    def _print_success(self, text: str) -> None:
        """Print success message."""
        print(self._color(f"  ✅ {text}", 'green'))
    
    def _print_error(self, text: str) -> None:
        """Print error message."""
        print(self._color(f"  ❌ {text}", 'red'))
    
    def _print_warning(self, text: str) -> None:
        """Print warning message."""
        print(self._color(f"  ⚠ {text}", 'yellow'))
    
    def _print_info(self, text: str) -> None:
        """Print info message."""
        print(self._color(f"  ℹ {text}", 'blue'))
    
    def _print_progress_bar(self, entropy: float, max_entropy: float = 128) -> None:
        """
        Print a progress bar based on entropy.
        
        Args:
            entropy: Current entropy value
            max_entropy: Maximum entropy for scale
        """
        bar_length = 40
        percentage = min(100, (entropy / max_entropy) * 100)
        filled = int(bar_length * percentage / 100)
        bar = '█' * filled + '░' * (bar_length - filled)
        
        # Choose color based on percentage
        if percentage >= 80:
            color = 'green'
        elif percentage >= 60:
            color = 'yellow'
        elif percentage >= 40:
            color = 'purple'
        else:
            color = 'red'
        
        print(self._color(f"\n  [{bar}] {percentage:.1f}%", color))
    
    def run(self) -> None:
        """Main CLI loop."""
        self._print_header("ADVANCED PASSWORD STRENGTH CHECKER")
        print("\nThis tool performs comprehensive security analysis")
        print("using entropy calculation and pattern detection.\n")
        
        while True:
            print("\n" + "-" * 60)
            print("Options:")
            print("  1. Check a password")
            print("  2. View security metrics explanation")
            print("  3. Exit")
            
            choice = input("\nEnter choice (1-3): ").strip()
            
            if choice == "1":
                pwd = input("\nEnter password to analyze: ")
                
                try:
                    report = self.manager.analyze(pwd)
                    
                    # Display results
                    print("\n" + self._color("═" * 60, 'cyan'))
                    print(self._color("  ANALYSIS RESULTS", 'bold'))
                    print(self._color("═" * 60, 'cyan'))
                    
                    print(f"\nPassword: {self._color('*' * len(pwd), 'cyan')}")
                    print(f"Length: {len(pwd)} characters")
                    print(f"Character Set Size: {report.charset_size}")
                    
                    # Progress bar for entropy
                    self._print_progress_bar(report.entropy)
                    
                    print(f"\nEntropy: {self._color(str(report.entropy) + ' bits', 'bold')}")
                    
                    # Strength with color
                    strength_colors = {
                        'Very Weak': 'red',
                        'Weak': 'red',
                        'Moderate': 'yellow',
                        'Strong': 'green',
                        'Very Strong': 'green'
                    }
                    strength_color = strength_colors.get(report.strength, 'reset')
                    print(f"Strength: {self._color(report.strength, strength_color)}")
                    
                    # Crack time
                    if 'years' in report.crack_time or 'Centuries' in report.crack_time:
                        crack_color = 'green'
                    elif 'days' in report.crack_time:
                        crack_color = 'yellow'
                    else:
                        crack_color = 'red'
                    print(f"Estimated Crack Time: {self._color(report.crack_time, crack_color)}")
                    
                    # Security checks
                    if report.passed_checks:
                        self._print_section("Passed Security Checks")
                        for check in report.passed_checks:
                            self._print_success(check)
                    
                    if report.failed_checks:
                        self._print_section("Failed Security Checks")
                        for check in report.failed_checks:
                            self._print_error(check)
                    
                    if report.suggestions:
                        self._print_section("Improvement Suggestions")
                        for i, suggestion in enumerate(report.suggestions, 1):
                            print(f"  {i}. {suggestion}")
                    
                except ValueError as e:
                    self._print_error(str(e))
                
                input("\nPress Enter to continue...")
                
            elif choice == "2":
                self._print_section("Security Metrics Explained")
                print("\n• Entropy: Measures password randomness in bits")
                print("  Higher entropy = harder to crack")
                print("  Formula: length × log₂(charset size)\n")
                
                print("• Character Sets:")
                print("  - Lowercase (a-z): 26 possibilities")
                print("  - Uppercase (A-Z): 26 possibilities")
                print("  - Digits (0-9): 10 possibilities")
                print("  - Special chars: ~32 possibilities\n")
                
                print("• Strength Classification:")
                print("  Very Weak: < 28 bits (cracked instantly)")
                print("  Weak: 28-35 bits (cracked quickly)")
                print("  Moderate: 36-59 bits (cracked in hours/days)")
                print("  Strong: 60-127 bits (cracked in years)")
                print("  Very Strong: 128+ bits (centuries)\n")
                
                print("• Crack Time Estimation:")
                print(f"  Based on {GUESSES_PER_SECOND:,} guesses/second")
                print("  (Modern GPU capability)")
                
                input("\nPress Enter to continue...")
                
            elif choice == "3":
                self._print_header("THANK YOU FOR USING PASSWORD CHECKER")
                print("\nStay secure! 🔐\n")
                break
            else:
                self._print_error("Invalid choice. Please enter 1-3")


# ===================================================
# GRAPHICAL USER INTERFACE (GUI) - SRP
# ===================================================

class PasswordGUI:
    """
    Graphical interface for password checking.
    
    This class follows SRP - it only handles GUI presentation.
    It depends on PasswordManager abstraction (DIP).
    """
    
    def __init__(self, manager: PasswordManager):
        """
        Initialize GUI with password manager.
        
        Args:
            manager: PasswordManager instance
        """
        self.manager = manager
        self.setup_ui()
    
    def setup_ui(self) -> None:
        """Create all GUI elements."""
        self.root = tk.Tk()
        self.root.title("🔐 Advanced Password Strength Checker")
        self.root.geometry("700x650")
        self.root.minsize(650, 600)
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors for labels
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"))
        style.configure("Title.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("Success.TLabel", foreground="#2e7d32")
        style.configure("Error.TLabel", foreground="#c62828")
        style.configure("Warning.TLabel", foreground="#f57c00")
        style.configure("Info.TLabel", foreground="#1565c0")
        
        # Configure progress bar styles for different strengths
        style.configure("VeryWeak.Horizontal.TProgressbar", background='#c62828')
        style.configure("Weak.Horizontal.TProgressbar", background='#c62828')
        style.configure("Moderate.Horizontal.TProgressbar", background='#f57c00')
        style.configure("Strong.Horizontal.TProgressbar", background='#2e7d32')
        style.configure("VeryStrong.Horizontal.TProgressbar", background='#1b5e20')
        
        # Main container
        main = ttk.Frame(self.root, padding="20")
        main.pack(fill=tk.BOTH, expand=True)
        
        # Header
        header = ttk.Label(main, text="Advanced Password Strength Checker", style="Header.TLabel")
        header.pack(pady=(0, 20))
        
        # Input section
        input_frame = ttk.LabelFrame(main, text="Enter Password", padding="15")
        input_frame.pack(fill=tk.X, pady=(0, 20))
        
        # Password entry with show/hide
        entry_frame = ttk.Frame(input_frame)
        entry_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(entry_frame, text="Password:", style="Title.TLabel").pack(side=tk.LEFT)
        
        self.password_var = tk.StringVar()
        self.password_var.trace('w', self.on_password_change)
        
        self.password_entry = ttk.Entry(entry_frame, textvariable=self.password_var, width=40)
        self.password_entry.pack(side=tk.LEFT, padx=(10, 10))
        self.password_entry.config(show="*")
        
        # Show/Hide checkbox
        self.show_password = tk.BooleanVar(value=False)
        self.show_check = ttk.Checkbutton(
            entry_frame, 
            text="Show", 
            variable=self.show_password,
            command=self.toggle_password_visibility
        )
        self.show_check.pack(side=tk.LEFT)
        
        # Strength meter frame
        meter_frame = ttk.Frame(input_frame)
        meter_frame.pack(fill=tk.X, pady=(10, 5))
        
        ttk.Label(meter_frame, text="Strength:", style="Title.TLabel").pack(side=tk.LEFT)
        
        self.strength_label = ttk.Label(meter_frame, text="Not analyzed", font=("Segoe UI", 10, "bold"))
        self.strength_label.pack(side=tk.LEFT, padx=(10, 0))
        
        # Progress bar (initially without a special style)
        self.progress = ttk.Progressbar(input_frame, length=400, mode='determinate', maximum=100)
        self.progress.pack(pady=(5, 0))
        
        # Metrics frame
        metrics_frame = ttk.LabelFrame(main, text="Security Metrics", padding="15")
        metrics_frame.pack(fill=tk.X, pady=(0, 20))
        
        # Metrics grid
        metrics_grid = ttk.Frame(metrics_frame)
        metrics_grid.pack(fill=tk.X)
        
        # Left column
        left_col = ttk.Frame(metrics_grid)
        left_col.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        self.length_label = ttk.Label(left_col, text="Length: 0")
        self.length_label.pack(anchor=tk.W, pady=2)
        
        self.charset_label = ttk.Label(left_col, text="Character Set: 0")
        self.charset_label.pack(anchor=tk.W, pady=2)
        
        self.entropy_label = ttk.Label(left_col, text="Entropy: 0 bits")
        self.entropy_label.pack(anchor=tk.W, pady=2)
        
        # Right column
        right_col = ttk.Frame(metrics_grid)
        right_col.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(20, 0))
        
        self.crack_time_label = ttk.Label(right_col, text="Crack Time: Unknown")
        self.crack_time_label.pack(anchor=tk.W, pady=2)
        
        self.classification_label = ttk.Label(right_col, text="Classification: Not Analyzed")
        self.classification_label.pack(anchor=tk.W, pady=2)
        
        # Report section
        report_frame = ttk.LabelFrame(main, text="Security Report", padding="15")
        report_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        
        # Text widget with scrollbar
        text_frame = ttk.Frame(report_frame)
        text_frame.pack(fill=tk.BOTH, expand=True)
        
        self.report_text = tk.Text(
            text_frame, 
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg="#f5f5f5",
            relief=tk.FLAT,
            padx=10,
            pady=10,
            height=12
        )
        self.report_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        scrollbar = ttk.Scrollbar(text_frame, orient=tk.VERTICAL, command=self.report_text.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.report_text.config(yscrollcommand=scrollbar.set)
        
        # Button frame
        button_frame = ttk.Frame(main)
        button_frame.pack(fill=tk.X, pady=(5, 0))
        
        ttk.Button(button_frame, text="Clear", command=self.clear_input).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="What is Entropy?", command=self.show_entropy_info).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Exit", command=self.root.quit).pack(side=tk.RIGHT, padx=5)
        
        # Bind Enter key
        self.root.bind('<Return>', lambda e: self.on_password_change())
    
    def toggle_password_visibility(self) -> None:
        """Toggle password visibility in entry field."""
        if self.show_password.get():
            self.password_entry.config(show="")
        else:
            self.password_entry.config(show="*")
    
    def clear_input(self) -> None:
        """Clear password input and reset display."""
        self.password_var.set("")
        self.report_text.delete(1.0, tk.END)
        self.progress['value'] = 0
        self.strength_label.config(text="Not analyzed")
        self.reset_metrics()
    
    def reset_metrics(self) -> None:
        """Reset metrics labels to default."""
        self.length_label.config(text="Length: 0")
        self.charset_label.config(text="Character Set: 0")
        self.entropy_label.config(text="Entropy: 0 bits")
        self.crack_time_label.config(text="Crack Time: Unknown")
        self.classification_label.config(text="Classification: Not Analyzed")
    
    def update_metrics(self, report: SecurityReport) -> None:
        """Update metrics display with analysis results."""
        self.length_label.config(text=f"Length: {report.password.length}")
        self.charset_label.config(text=f"Character Set: {report.charset_size}")
        self.entropy_label.config(text=f"Entropy: {report.entropy} bits")
        self.crack_time_label.config(text=f"Crack Time: {report.crack_time}")
        self.classification_label.config(text=f"Classification: {report.strength}")
        
        # Update progress bar value
        max_entropy = 128
        percentage = min(100, (report.entropy / max_entropy) * 100)
        self.progress['value'] = percentage
        
        # Update progress bar color based on strength
        strength_key = report.strength.replace(' ', '')
        style_name = f"{strength_key}.Horizontal.TProgressbar"
        self.progress.config(style=style_name)
        
        # Update strength label color
        colors = {
            'Very Weak': '#c62828',
            'Weak': '#c62828',
            'Moderate': '#f57c00',
            'Strong': '#2e7d32',
            'Very Strong': '#1b5e20'
        }
        self.strength_label.config(text=report.strength, foreground=colors.get(report.strength, 'black'))
    
    def update_report(self, report: SecurityReport) -> None:
        """Update report text with analysis results."""
        self.report_text.delete(1.0, tk.END)
        
        # Configure tags for colors
        self.report_text.tag_config("header", font=("Segoe UI", 11, "bold"))
        self.report_text.tag_config("success", foreground="#2e7d32")
        self.report_text.tag_config("error", foreground="#c62828")
        self.report_text.tag_config("warning", foreground="#f57c00")
        self.report_text.tag_config("info", foreground="#1565c0")
        
        # Insert report
        self.report_text.insert(tk.END, "SECURITY ANALYSIS REPORT\n", "header")
        self.report_text.insert(tk.END, "=" * 50 + "\n\n")
        
        self.report_text.insert(tk.END, f"Password: ", "bold")
        self.report_text.insert(tk.END, f"{'*' * report.password.length}\n")
        self.report_text.insert(tk.END, f"Length: ", "bold")
        self.report_text.insert(tk.END, f"{report.password.length} characters\n")
        self.report_text.insert(tk.END, f"Character Set Size: ", "bold")
        self.report_text.insert(tk.END, f"{report.charset_size}\n")
        self.report_text.insert(tk.END, f"Entropy: ", "bold")
        self.report_text.insert(tk.END, f"{report.entropy} bits\n")
        self.report_text.insert(tk.END, f"Strength: ", "bold")
        self.report_text.insert(tk.END, f"{report.strength}\n")
        self.report_text.insert(tk.END, f"Crack Time: ", "bold")
        self.report_text.insert(tk.END, f"{report.crack_time}\n\n")
        
        if report.passed_checks:
            self.report_text.insert(tk.END, "✅ PASSED CHECKS:\n", "success")
            for check in report.passed_checks:
                self.report_text.insert(tk.END, f"  • {check}\n")
            self.report_text.insert(tk.END, "\n")
        
        if report.failed_checks:
            self.report_text.insert(tk.END, "❌ FAILED CHECKS:\n", "error")
            for check in report.failed_checks:
                self.report_text.insert(tk.END, f"  • {check}\n")
            self.report_text.insert(tk.END, "\n")
        
        if report.suggestions:
            self.report_text.insert(tk.END, "💡 SUGGESTIONS:\n", "warning")
            for i, suggestion in enumerate(report.suggestions, 1):
                self.report_text.insert(tk.END, f"  {i}. {suggestion}\n")
    
    def show_entropy_info(self) -> None:
        """Display information about entropy in a popup."""
        info = """ENTROPY EXPLAINED

Entropy measures password randomness in bits.
Formula: length × log₂(character set size)

Character Sets:
• Lowercase (a-z): 26 possibilities
• Uppercase (A-Z): 26 possibilities
• Digits (0-9): 10 possibilities
• Special chars: ~32 possibilities

Strength Classification:
• Very Weak: < 28 bits (cracked instantly)
• Weak: 28-35 bits (cracked quickly)
• Moderate: 36-59 bits (cracked in hours/days)
• Strong: 60-127 bits (cracked in years)
• Very Strong: 128+ bits (centuries)"""
        
        messagebox.showinfo("What is Entropy?", info)
    
    def on_password_change(self, *args) -> None:
        """Handle real‑time password analysis on every keystroke."""
        pwd = self.password_var.get()
        if not pwd:
            self.clear_input()
            return
        try:
            report = self.manager.analyze(pwd)
            self.update_metrics(report)
            self.update_report(report)
        except ValueError:
            # Ignore empty password during typing
            pass
    
    def run(self) -> None:
        """Start the GUI main loop."""
        self.root.mainloop()


# ===================================================
# MAIN ENTRY POINT
# ===================================================

def main() -> None:
    """Application entry point – choose CLI or GUI."""
    # Create the password manager and add all security rules
    manager = PasswordManager()
    manager.add_rule(detect_common_passwords)
    manager.add_rule(detect_keyboard_patterns)
    manager.add_rule(detect_sequential_characters)
    manager.add_rule(detect_repeated_characters)
    manager.add_rule(detect_personal_info)
    
    # Ask user for interface preference
    print("\n🔐 ADVANCED PASSWORD STRENGTH CHECKER")
    print("=" * 50)
    mode = input("Choose interface: [1] CLI [2] GUI : ").strip()
    
    if mode == "2":
        app = PasswordGUI(manager)
        app.run()
    else:
        app = ConsoleApp(manager)
        app.run()


if __name__ == "__main__":
    main()