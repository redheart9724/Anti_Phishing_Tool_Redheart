#!/usr/bin/env python3
"""
Advanced Anti-Phishing Detection System

Redheart_9724
"""

import re
import dns.resolver
import requests
import json
import socket
import ssl
import whois
from urllib.parse import urlparse, urljoin
import email
from email.header import decode_header
import tkinter as tk
from tkinter import ttk, messagebox
import threading
from datetime import datetime, timedelta
import hashlib
import warnings
warnings.filterwarnings('ignore')

class PhishingDetector:
    def __init__(self):
        self.suspicious_keywords = [
            'verify', 'account', 'banking', 'login', 'password', 'urgent',
            'security', 'update', 'confirm', 'suspend', 'restrict', 'phishing',
            'immediately', 'action required', 'unauthorized access'
        ]
        
        self.trusted_domains = [
            'gmail.com', 'outlook.com', 'microsoft.com', 'google.com',
            'protonmail.com', 'apple.com', 'amazon.com', 'paypal.com'
        ]
        
        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
            'cli.gs', 'yfrog.com', 'migre.me', 'ff.im', 'tiny.cc', 'url4.eu',
            'tr.im', 'twit.ac', 'su.pr', 'twurl.nl', 'snipurl.com', 'short.to',
            'budurl.com', 'ping.fm', 'post.ly', 'just.as', 'bkite.com', 'snipr.com',
            'fic.kr', 'loopt.us', 'doiop.com', 'twitclicks.com', 'deck.ly', 'vb.ly'
        ]

    def analyze_email_headers(self, raw_email):
        """Comprehensive email header analysis"""
        analysis_result = {
            'score': 0,
            'warnings': [],
            'details': {},
            'verdict': 'Clean'
        }
        
        try:
            msg = email.message_from_string(raw_email)
            headers_dict = dict(msg.items())
            
            # Analyze From header
            from_header = headers_dict.get('From', '')
            analysis_result['details']['from_header'] = from_header
            
            # Extract sender domain
            sender_domain = self.extract_domain_from_email(from_header)
            analysis_result['details']['sender_domain'] = sender_domain
            
            # Check for display name spoofing
            self.check_display_name_spoofing(from_header, analysis_result)
            
            # SPF Check
            self.check_spf(headers_dict, sender_domain, analysis_result)
            
            # DKIM Check (simplified)
            self.check_dkim(headers_dict, analysis_result)
            
            # DMARC Check
            self.check_dmarc(headers_dict, sender_domain, analysis_result)
            
            # Check for suspicious headers
            self.check_suspicious_headers(headers_dict, analysis_result)
            
            # Analyze Received headers
            self.analyze_received_headers(headers_dict, analysis_result)
            
            # Calculate final score
            self.calculate_risk_score(analysis_result)
            
        except Exception as e:
            analysis_result['warnings'].append(f"Header analysis error: {str(e)}")
            
        return analysis_result

    def extract_domain_from_email(self, email_header):
        """Extract domain from email header"""
        try:
            match = re.search(r'@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', email_header)
            return match.group(1) if match else "unknown"
        except:
            return "unknown"

    def check_display_name_spoofing(self, from_header, analysis_result):
        """Check for display name impersonation"""
        try:
            decoded_header = decode_header(from_header)
            display_name = ""
            email_address = ""
            
            for part, encoding in decoded_header:
                if isinstance(part, bytes):
                    if encoding:
                        display_name += part.decode(encoding)
                    else:
                        display_name += part.decode('utf-8', errors='ignore')
                else:
                    display_name += part
            
            # Extract email from display name
            email_match = re.search(r'<([^>]+)>', display_name)
            if email_match:
                email_address = email_match.group(1)
                actual_display_name = re.sub(r'<[^>]+>', '', display_name).strip()
                
                # Check if display name mimics trusted entity
                trusted_entities = ['Microsoft', 'Google', 'Apple', 'Amazon', 'PayPal', 'Bank'] # Add your own custom domain entity in case you want to make it more personal usages
                for entity in trusted_entities:
                    if entity.lower() in actual_display_name.lower():
                        domain = self.extract_domain_from_email(email_address)
                        if domain not in self.trusted_domains:
                            analysis_result['warnings'].append(
                                f"Display name spoofing detected: '{actual_display_name}' "
                                f"from untrusted domain '{domain}'"
                            )
                            analysis_result['score'] += 30
                            
        except Exception as e:
            analysis_result['warnings'].append(f"Display name check error: {str(e)}")

    def check_spf(self, headers, sender_domain, analysis_result):
        """Check SPF record"""
        try:
            received_spf = headers.get('Received-SPF', '')
            authentication_results = headers.get('Authentication-Results', '')
            
            if 'pass' in received_spf.lower() or 'pass' in authentication_results.lower():
                analysis_result['details']['spf'] = 'PASS'
            elif 'fail' in received_spf.lower() or 'fail' in authentication_results.lower():
                analysis_result['details']['spf'] = 'FAIL'
                analysis_result['warnings'].append("SPF validation failed")
                analysis_result['score'] += 25
            else:
                analysis_result['details']['spf'] = 'NEUTRAL'
                analysis_result['score'] += 10
                
        except Exception as e:
            analysis_result['details']['spf'] = 'ERROR'
            analysis_result['warnings'].append(f"SPF check error: {str(e)}")

    def check_dkim(self, headers, analysis_result):
        """Check DKIM signature"""
        try:
            dkim_header = headers.get('DKIM-Signature', '')
            authentication_results = headers.get('Authentication-Results', '')
            
            if dkim_header:
                if 'pass' in authentication_results.lower():
                    analysis_result['details']['dkim'] = 'PASS'
                else:
                    analysis_result['details']['dkim'] = 'FAIL'
                    analysis_result['warnings'].append("DKIM validation failed")
                    analysis_result['score'] += 20
            else:
                analysis_result['details']['dkim'] = 'MISSING'
                analysis_result['score'] += 15
                
        except Exception as e:
            analysis_result['details']['dkim'] = 'ERROR'

    def check_dmarc(self, headers, sender_domain, analysis_result):
        """Check DMARC policy"""
        try:
            auth_results = headers.get('Authentication-Results', '')
            
            if 'dmarc=pass' in auth_results.lower():
                analysis_result['details']['dmarc'] = 'PASS'
            elif 'dmarc=fail' in auth_results.lower():
                analysis_result['details']['dmarc'] = 'FAIL'
                analysis_result['warnings'].append("DMARC validation failed")
                analysis_result['score'] += 25
            else:
                analysis_result['details']['dmarc'] = 'NEUTRAL'
                analysis_result['score'] += 10
                
        except Exception as e:
            analysis_result['details']['dmarc'] = 'ERROR'

    def check_suspicious_headers(self, headers, analysis_result):
        """Check for suspicious header patterns"""
        suspicious_headers = []
        
        # Check for missing common headers
        if 'Message-ID' not in headers:
            suspicious_headers.append("Missing Message-ID")
            analysis_result['score'] += 5
            
        if 'Date' not in headers:
            suspicious_headers.append("Missing Date header")
            analysis_result['score'] += 5
            
        # Check for mismatched domains in headers
        from_domain = self.extract_domain_from_email(headers.get('From', ''))
        return_path = headers.get('Return-Path', '')
        return_path_domain = self.extract_domain_from_email(return_path)
        
        if from_domain != return_path_domain and from_domain != "unknown":
            suspicious_headers.append(f"From domain {from_domain} doesn't match Return-Path domain {return_path_domain}")
            analysis_result['score'] += 20
            
        if suspicious_headers:
            analysis_result['warnings'].extend(suspicious_headers)

    def analyze_received_headers(self, headers, analysis_result):
        """Analyze received headers for routing anomalies"""
        try:
            received_headers = [v for k, v in headers.items() if k.lower() == 'received']
            
            if len(received_headers) > 0:
                first_hop = received_headers[-1]  # Last received header is first hop
                last_hop = received_headers[0]   # First received header is last hop
                
                # Extract IPs and domains from received headers
                ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
                first_hop_ips = re.findall(ip_pattern, first_hop)
                last_hop_ips = re.findall(ip_pattern, last_hop)
                
                if first_hop_ips and last_hop_ips:
                    analysis_result['details']['routing'] = {
                        'first_hop': first_hop_ips[0],
                        'last_hop': last_hop_ips[0]
                    }
                    
        except Exception as e:
            analysis_result['warnings'].append(f"Received headers analysis error: {str(e)}")

    def analyze_urls(self, email_body):
        """Analyze URLs in email body for manipulation"""
        url_analysis = {
            'suspicious_urls': [],
            'safe_urls': [],
            'total_urls': 0,
            'risk_score': 0
        }
        
        try:
            # Find all URLs in the email body
            url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
            urls = re.findall(url_pattern, email_body)
            url_analysis['total_urls'] = len(urls)
            
            for url in urls:
                url_risk = self.analyze_single_url(url)
                if url_risk['suspicious']:
                    url_analysis['suspicious_urls'].append(url_risk)
                    url_analysis['risk_score'] += url_risk['risk_score']
                else:
                    url_analysis['safe_urls'].append(url_risk)
                    
        except Exception as e:
            url_analysis['error'] = str(e)
            
        return url_analysis

    def analyze_single_url(self, url):
        """Analyze a single URL for phishing indicators"""
        url_risk = {
            'original_url': url,
            'suspicious': False,
            'risk_score': 0,
            'warnings': [],
            'details': {}
        }
        
        try:
            parsed = urlparse(url if url.startswith('http') else f'http://{url}')
            domain = parsed.netloc.lower()
            
            # Check for URL shorteners
            if any(shortener in domain for shortener in self.url_shorteners):
                url_risk['warnings'].append("URL uses shortening service")
                url_risk['risk_score'] += 20
                url_risk['suspicious'] = True
                
            # Check for IP address in URL
            ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
            if re.match(ip_pattern, domain):
                url_risk['warnings'].append("URL uses IP address instead of domain")
                url_risk['risk_score'] += 25
                url_risk['suspicious'] = True
                
            # Check for homoglyphs and character manipulation
            if self.check_homoglyphs(domain):
                url_risk['warnings'].append("Domain uses suspicious characters (homoglyphs)")
                url_risk['risk_score'] += 30
                url_risk['suspicious'] = True
                
            # Check for subdomain tricks
            if self.check_subdomain_tricks(domain):
                url_risk['warnings'].append("Suspicious subdomain structure detected")
                url_risk['risk_score'] += 25
                url_risk['suspicious'] = True
                
            # Check domain age (if we can get whois info)
            domain_age = self.check_domain_age(domain)
            if domain_age and domain_age < 30:  # Less than 30 days old
                url_risk['warnings'].append(f"Domain is very new ({domain_age} days)")
                url_risk['risk_score'] += 20
                url_risk['suspicious'] = True
                
            # Check for HTTPS
            if not url.startswith('https'):
                url_risk['warnings'].append("URL does not use HTTPS")
                url_risk['risk_score'] += 10
                
            url_risk['details']['domain'] = domain
            url_risk['details']['domain_age'] = domain_age
            
        except Exception as e:
            url_risk['warnings'].append(f"URL analysis error: {str(e)}")
            
        return url_risk

    def check_homoglyphs(self, domain):
        """Check for homoglyph attacks in domain"""
        suspicious_chars = ['ȼ', 'ⓒ', '©', '℀', 'ª', 'ₐ', '⒜', 'ⓐ', 'а', '𝒶', 'а', 'а', 'α']
        for char in suspicious_chars:
            if char in domain:
                return True
        return False

    def check_subdomain_tricks(self, domain):
        """Check for subdomain deception"""
        trusted_domains = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'paypal.com']
        parts = domain.split('.')
        
        if len(parts) > 2:
            subdomain = '.'.join(parts[:-2])
            main_domain = '.'.join(parts[-2:])
            
            # Check if subdomain contains trusted brand names
            for trusted in trusted_domains:
                if trusted in subdomain and main_domain != trusted:
                    return True
                    
        return False

    def check_domain_age(self, domain):
        """Check domain registration age"""
        try:
            domain_info = whois.whois(domain)
            if domain_info.creation_date:
                if isinstance(domain_info.creation_date, list):
                    creation_date = domain_info.creation_date[0]
                else:
                    creation_date = domain_info.creation_date
                    
                if isinstance(creation_date, datetime):
                    age = (datetime.now() - creation_date).days
                    return age
        except:
            pass
        return None

    def calculate_risk_score(self, analysis_result):
        """Calculate overall risk score and verdict"""
        score = analysis_result['score']
        
        if score >= 70:
            analysis_result['verdict'] = 'HIGH RISK - Likely Phishing'
            analysis_result['risk_level'] = 'high'
        elif score >= 40:
            analysis_result['verdict'] = 'MEDIUM RISK - Suspicious'
            analysis_result['risk_level'] = 'medium'
        elif score >= 20:
            analysis_result['verdict'] = 'LOW RISK - Caution Advised'
            analysis_result['risk_level'] = 'low'
        else:
            analysis_result['verdict'] = 'CLEAN - No significant threats detected'
            analysis_result['risk_level'] = 'clean'

    def comprehensive_analysis(self, raw_email, email_body):
        """Perform comprehensive phishing analysis"""
        header_analysis = self.analyze_email_headers(raw_email)
        url_analysis = self.analyze_urls(email_body)
        
        # Combine results
        combined_score = header_analysis['score'] + url_analysis['risk_score']
        
        final_result = {
            'header_analysis': header_analysis,
            'url_analysis': url_analysis,
            'combined_risk_score': combined_score,
            'timestamp': datetime.now().isoformat(),
            'overall_verdict': 'CLEAN'
        }
        
        # Determine overall verdict
        if combined_score >= 70:
            final_result['overall_verdict'] = 'HIGH RISK - Likely Phishing'
        elif combined_score >= 40:
            final_result['overall_verdict'] = 'MEDIUM RISK - Suspicious'
        elif combined_score >= 20:
            final_result['overall_verdict'] = 'LOW RISK - Review Recommended'
            
        return final_result


class AntiPhishingGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Anti-Phishing Analyzer - REDHEART")
        self.root.geometry("1000x700")
        
        self.detector = PhishingDetector()
        
        self.setup_ui()
        
    def setup_ui(self):
        # Main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Title
        title_label = ttk.Label(main_frame, text="Advanced Anti-Phishing Detection System", 
                               font=('Arial', 16, 'bold'))
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # Email input section
        email_frame = ttk.LabelFrame(main_frame, text="Email Analysis", padding="10")
        email_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        
        ttk.Label(email_frame, text="Raw Email Headers:").grid(row=0, column=0, sticky=tk.W)
        self.headers_text = tk.Text(email_frame, height=8, width=80)
        self.headers_text.grid(row=1, column=0, columnspan=2, pady=(5, 10))
        
        ttk.Label(email_frame, text="Email Body:").grid(row=2, column=0, sticky=tk.W)
        self.body_text = tk.Text(email_frame, height=6, width=80)
        self.body_text.grid(row=3, column=0, columnspan=2, pady=(5, 10))
        
        # Analyze button
        self.analyze_btn = ttk.Button(email_frame, text="Analyze Email", command=self.analyze_email)
        self.analyze_btn.grid(row=4, column=0, pady=10)
        
        # Clear button
        self.clear_btn = ttk.Button(email_frame, text="Clear", command=self.clear_fields)
        self.clear_btn.grid(row=4, column=1, pady=10)
        
        # Results section
        results_frame = ttk.LabelFrame(main_frame, text="Analysis Results", padding="10")
        results_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        
        # Create notebook for tabbed results
        self.notebook = ttk.Notebook(results_frame)
        self.notebook.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Summary tab
        self.summary_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.summary_frame, text="Summary")
        
        # Headers tab
        self.headers_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.headers_frame, text="Header Analysis")
        
        # URLs tab
        self.urls_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.urls_frame, text="URL Analysis")
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(2, weight=1)
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        
    def analyze_email(self):
        """Perform email analysis in separate thread"""
        def analysis_thread():
            self.analyze_btn.config(state='disabled')
            
            try:
                raw_headers = self.headers_text.get("1.0", tk.END).strip()
                email_body = self.body_text.get("1.0", tk.END).strip()
                
                if not raw_headers:
                    messagebox.showwarning("Input Error", "Please enter email headers to analyze")
                    return
                
                # Perform analysis
                result = self.detector.comprehensive_analysis(raw_headers, email_body)
                
                # Update UI with results
                self.root.after(0, lambda: self.display_results(result))
                
            except Exception as e:
                self.root.after(0, lambda: messagebox.showerror("Analysis Error", str(e)))
            finally:
                self.root.after(0, lambda: self.analyze_btn.config(state='normal'))
        
        threading.Thread(target=analysis_thread, daemon=True).start()
    
    def display_results(self, result):
        """Display analysis results in the GUI"""
        self.display_summary(result)
        self.display_header_analysis(result['header_analysis'])
        self.display_url_analysis(result['url_analysis'])
    
    def display_summary(self, result):
        """Display summary results"""
        # Clear previous results
        for widget in self.summary_frame.winfo_children():
            widget.destroy()
            
        # Overall verdict with color coding
        risk_level = result['overall_verdict']
        color = 'red' if 'HIGH' in risk_level else 'orange' if 'MEDIUM' in risk_level else 'yellow' if 'LOW' in risk_level else 'green'
        
        ttk.Label(self.summary_frame, text="Overall Verdict:", font=('Arial', 12, 'bold')).grid(row=0, column=0, sticky=tk.W)
        verdict_label = ttk.Label(self.summary_frame, text=risk_level, font=('Arial', 12, 'bold'), foreground=color)
        verdict_label.grid(row=0, column=1, sticky=tk.W, padx=(10, 0))
        
        ttk.Label(self.summary_frame, text="Combined Risk Score:").grid(row=1, column=0, sticky=tk.W, pady=(10, 0))
        ttk.Label(self.summary_frame, text=f"{result['combined_risk_score']}/100").grid(row=1, column=1, sticky=tk.W, padx=(10, 0), pady=(10, 0))
        
        # Header analysis summary
        ttk.Label(self.summary_frame, text="Header Analysis Score:", font=('Arial', 10, 'bold')).grid(row=2, column=0, sticky=tk.W, pady=(10, 0))
        ttk.Label(self.summary_frame, text=f"{result['header_analysis']['score']}/100").grid(row=2, column=1, sticky=tk.W, padx=(10, 0), pady=(10, 0))
        
        # URL analysis summary
        ttk.Label(self.summary_frame, text="URL Risk Score:").grid(row=3, column=0, sticky=tk.W, pady=(5, 0))
        ttk.Label(self.summary_frame, text=f"{result['url_analysis']['risk_score']}/100").grid(row=3, column=1, sticky=tk.W, padx=(10, 0), pady=(5, 0))
        
        ttk.Label(self.summary_frame, text="Suspicious URLs Found:").grid(row=4, column=0, sticky=tk.W, pady=(5, 0))
        ttk.Label(self.summary_frame, text=str(len(result['url_analysis']['suspicious_urls']))).grid(row=4, column=1, sticky=tk.W, padx=(10, 0), pady=(5, 0))
        
        # Warnings
        if result['header_analysis']['warnings']:
            ttk.Label(self.summary_frame, text="Key Warnings:", font=('Arial', 10, 'bold')).grid(row=5, column=0, sticky=tk.W, pady=(10, 0))
            
            for i, warning in enumerate(result['header_analysis']['warnings'][:3]):  # Show first 3 warnings
                ttk.Label(self.summary_frame, text=f"• {warning}", wraplength=600).grid(row=6+i, column=0, columnspan=2, sticky=tk.W, pady=(2, 0))
    
    def display_header_analysis(self, header_analysis):
        """Display header analysis details"""
        for widget in self.headers_frame.winfo_children():
            widget.destroy()
            
        row = 0
        ttk.Label(self.headers_frame, text="Header Analysis Details", font=('Arial', 11, 'bold')).grid(row=row, column=0, sticky=tk.W)
        row += 1
        
        # Display key header checks
        checks = [
            ("SPF Check", header_analysis['details'].get('spf', 'N/A')),
            ("DKIM Check", header_analysis['details'].get('dkim', 'N/A')),
            ("DMARC Check", header_analysis['details'].get('dmarc', 'N/A')),
            ("Sender Domain", header_analysis['details'].get('sender_domain', 'N/A'))
        ]
        
        for check_name, check_result in checks:
            ttk.Label(self.headers_frame, text=f"{check_name}:").grid(row=row, column=0, sticky=tk.W)
            ttk.Label(self.headers_frame, text=check_result).grid(row=row, column=1, sticky=tk.W, padx=(10, 0))
            row += 1
            
        # Display warnings
        if header_analysis['warnings']:
            ttk.Label(self.headers_frame, text="Security Warnings:", font=('Arial', 10, 'bold')).grid(row=row, column=0, columnspan=2, sticky=tk.W, pady=(10, 0))
            row += 1
            
            for warning in header_analysis['warnings']:
                warning_label = ttk.Label(self.headers_frame, text=f"• {warning}", wraplength=700, foreground='red')
                warning_label.grid(row=row, column=0, columnspan=2, sticky=tk.W)
                row += 1
    
    def display_url_analysis(self, url_analysis):
        """Display URL analysis results"""
        for widget in self.urls_frame.winfo_children():
            widget.destroy()
            
        row = 0
        ttk.Label(self.urls_frame, text="URL Analysis Results", font=('Arial', 11, 'bold')).grid(row=row, column=0, columnspan=2, sticky=tk.W)
        row += 1
        
        ttk.Label(self.urls_frame, text=f"Total URLs Found: {url_analysis['total_urls']}").grid(row=row, column=0, sticky=tk.W)
        row += 1
        
        ttk.Label(self.urls_frame, text=f"Suspicious URLs: {len(url_analysis['suspicious_urls'])}").grid(row=row, column=0, sticky=tk.W)
        row += 1
        
        # Display suspicious URLs
        if url_analysis['suspicious_urls']:
            ttk.Label(self.urls_frame, text="Suspicious URL Details:", font=('Arial', 10, 'bold')).grid(row=row, column=0, columnspan=2, sticky=tk.W, pady=(10, 0))
            row += 1
            
            for i, url_risk in enumerate(url_analysis['suspicious_urls']):
                ttk.Label(self.urls_frame, text=f"URL {i+1}:", font=('Arial', 9, 'bold')).grid(row=row, column=0, sticky=tk.W)
                row += 1
                
                ttk.Label(self.urls_frame, text=url_risk['original_url'], wraplength=700).grid(row=row, column=0, columnspan=2, sticky=tk.W)
                row += 1
                
                ttk.Label(self.urls_frame, text=f"Risk Score: {url_risk['risk_score']}").grid(row=row, column=0, sticky=tk.W)
                row += 1
                
                for warning in url_risk['warnings']:
                    ttk.Label(self.urls_frame, text=f"• {warning}", wraplength=700, foreground='orange').grid(row=row, column=0, columnspan=2, sticky=tk.W)
                    row += 1
                    
                row += 1  # Add spacing between URLs
    
    def clear_fields(self):
        """Clear all input fields"""
        self.headers_text.delete("1.0", tk.END)
        self.body_text.delete("1.0", tk.END)


def main():
    """Main function to run the application"""
    root = tk.Tk()
    app = AntiPhishingGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()