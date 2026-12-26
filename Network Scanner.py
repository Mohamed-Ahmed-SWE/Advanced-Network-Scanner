"""
*** IMPORTANT LEGAL DISCLAIMER & ETHICAL USE POLICY ***

This software is provided for educational purposes, ethical security testing, and academic
research ONLY.

- DO NOT USE THIS TOOL ON ANY NETWORK OR SYSTEM YOU DO NOT OWN OR HAVE EXPLICIT,
  WRITTEN PERMISSION TO TEST.
- Unauthorized scanning of networks is illegal and can lead to severe legal consequences.
- The authors and contributors of this software accept NO liability for any damage,
  data loss, or legal issues caused by the use or misuse of this tool.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

By using this software, you agree that you are solely responsible for your
actions and for complying with all applicable local, state, and federal laws.
"""

import customtkinter as ctk
from dotenv import load_dotenv

from netscan.ui.app import NetworkScannerApp

if __name__ == "__main__":
    load_dotenv()
    ctk.ThemeManager.theme["CTkFont"]["size"] = 15
    NetworkScannerApp().mainloop()
