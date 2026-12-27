"""Find the country of an internet address. The list is on this computer, so no address is ever sent.

Data: IP to Country Lite by DB-IP (https://db-ip.com), licence CC BY 4.0."""
import csv
import gzip
import io
import json
import socket
import urllib.error
import urllib.request
from array import array
from bisect import bisect_right
from datetime import date, timedelta
from pathlib import Path

LIST_FILE = Path.home() / ".network-scanner" / "countries.dat"
LIST_URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
CREDIT = "IP Geolocation by DB-IP (db-ip.com)"
LARGEST_DOWNLOAD, LARGEST_LIST = 30 * 1024 * 1024, 150 * 1024 * 1024
UNKNOWN = "ZZ"
NAMES = dict(item.split("=") for item in """AD=Andorra;AE=United Arab Emirates;AF=Afghanistan;AL=Albania;AM=Armenia;
AO=Angola;AR=Argentina;AT=Austria;AU=Australia;AZ=Azerbaijan;BA=Bosnia and Herzegovina;BB=Barbados;BD=Bangladesh;
BE=Belgium;BF=Burkina Faso;BG=Bulgaria;BH=Bahrain;BI=Burundi;BJ=Benin;BN=Brunei;BO=Bolivia;BR=Brazil;BS=Bahamas;
BT=Bhutan;BW=Botswana;BY=Belarus;BZ=Belize;CA=Canada;CD=DR Congo;CF=Central African Republic;CG=Congo;
CH=Switzerland;CI=Ivory Coast;CL=Chile;CM=Cameroon;CN=China;CO=Colombia;CR=Costa Rica;CU=Cuba;CV=Cape Verde;
CY=Cyprus;CZ=Czechia;DE=Germany;DJ=Djibouti;DK=Denmark;DO=Dominican Republic;DZ=Algeria;EC=Ecuador;EE=Estonia;
EG=Egypt;ER=Eritrea;ES=Spain;ET=Ethiopia;FI=Finland;FJ=Fiji;FR=France;GA=Gabon;GB=United Kingdom;GE=Georgia;
GH=Ghana;GM=Gambia;GN=Guinea;GR=Greece;GT=Guatemala;GY=Guyana;HK=Hong Kong;HN=Honduras;HR=Croatia;HT=Haiti;
HU=Hungary;ID=Indonesia;IE=Ireland;IL=Israel;IN=India;IQ=Iraq;IR=Iran;IS=Iceland;IT=Italy;JM=Jamaica;JO=Jordan;
JP=Japan;KE=Kenya;KG=Kyrgyzstan;KH=Cambodia;KP=North Korea;KR=South Korea;KW=Kuwait;KZ=Kazakhstan;LA=Laos;
LB=Lebanon;LK=Sri Lanka;LR=Liberia;LS=Lesotho;LT=Lithuania;LU=Luxembourg;LV=Latvia;LY=Libya;MA=Morocco;MC=Monaco;
MD=Moldova;ME=Montenegro;MG=Madagascar;MK=North Macedonia;ML=Mali;MM=Myanmar;MN=Mongolia;MO=Macao;MR=Mauritania;
MT=Malta;MU=Mauritius;MV=Maldives;MW=Malawi;MX=Mexico;MY=Malaysia;MZ=Mozambique;NA=Namibia;NE=Niger;NG=Nigeria;
NI=Nicaragua;NL=Netherlands;NO=Norway;NP=Nepal;NZ=New Zealand;OM=Oman;PA=Panama;PE=Peru;PG=Papua New Guinea;
PH=Philippines;PK=Pakistan;PL=Poland;PR=Puerto Rico;PS=Palestine;PT=Portugal;PY=Paraguay;QA=Qatar;RO=Romania;
RS=Serbia;RU=Russia;RW=Rwanda;SA=Saudi Arabia;SC=Seychelles;SD=Sudan;SE=Sweden;SG=Singapore;SI=Slovenia;
SK=Slovakia;SL=Sierra Leone;SN=Senegal;SO=Somalia;SR=Suriname;SS=South Sudan;SV=El Salvador;SY=Syria;SZ=Eswatini;
TD=Chad;TG=Togo;TH=Thailand;TJ=Tajikistan;TM=Turkmenistan;TN=Tunisia;TR=Turkey;TT=Trinidad and Tobago;TW=Taiwan;
TZ=Tanzania;UA=Ukraine;UG=Uganda;US=United States;UY=Uruguay;UZ=Uzbekistan;VA=Vatican City;VE=Venezuela;
VN=Vietnam;AG=Antigua and Barbuda;AI=Anguilla;AQ=Antarctica;AS=American Samoa;AW=Aruba;AX=Aland Islands;
BL=Saint Barthelemy;BM=Bermuda;BQ=Caribbean Netherlands;BV=Bouvet Island;CC=Cocos Islands;CK=Cook Islands;CW=Curacao;
CX=Christmas Island;DM=Dominica;EH=Western Sahara;FK=Falkland Islands;FM=Micronesia;FO=Faroe Islands;GD=Grenada;
GF=French Guiana;GG=Guernsey;GI=Gibraltar;GL=Greenland;GP=Guadeloupe;GQ=Equatorial Guinea;GS=South Georgia;GU=Guam;
GW=Guinea-Bissau;HM=Heard Island;IM=Isle of Man;IO=British Indian Ocean Territory;JE=Jersey;KI=Kiribati;KM=Comoros;
KN=Saint Kitts and Nevis;KY=Cayman Islands;LC=Saint Lucia;LI=Liechtenstein;MF=Saint Martin;MH=Marshall Islands;
MP=Northern Mariana Islands;MQ=Martinique;MS=Montserrat;NC=New Caledonia;NF=Norfolk Island;NR=Nauru;NU=Niue;
PF=French Polynesia;PM=Saint Pierre and Miquelon;PN=Pitcairn;PW=Palau;RE=Reunion;SB=Solomon Islands;SH=Saint Helena;
SJ=Svalbard;SM=San Marino;ST=Sao Tome and Principe;SX=Sint Maarten;TC=Turks and Caicos;TF=French Southern Lands;
TK=Tokelau;TL=Timor-Leste;TO=Tonga;TV=Tuvalu;UM=US Minor Islands;VC=Saint Vincent;VG=British Virgin Islands;
VI=US Virgin Islands;VU=Vanuatu;WF=Wallis and Futuna;WS=Samoa;XK=Kosovo;YT=Mayotte;YE=Yemen;ZA=South Africa;
ZM=Zambia;ZW=Zimbabwe;ZZ=Unknown country""".replace("\n", "").split(";"))


class CountryError(Exception):
    """The list could not be downloaded. The message is shown on the screen."""


def to_number(address):
    """Return (family, number). For IPv6 the first half is enough: it names one network"""
    if ":" in address:
        return 6, int.from_bytes(socket.inet_pton(socket.AF_INET6, address)[:8], "big")
    return 4, int.from_bytes(socket.inet_pton(socket.AF_INET, address), "big")


class Countries:
    def __init__(self, path=LIST_FILE):
        self.path = path
        self.starts = {4: array("I"), 6: array("Q")}  # The first address of each range, sorted
        self.codes = {4: b"", 6: b""}  # Two letters for each range
        self.month = ""
        self.found = {}

    @property
    def ready(self):
        return bool(self.month)

    def name(self, address):
        if address not in self.found:
            if len(self.found) > 20000:
                self.found.clear()
            try:
                family, number = to_number(address)
            except OSError:
                return NAMES[UNKNOWN]
            place = bisect_right(self.starts[family], number) - 1
            code = self.codes[family][place * 2:place * 2 + 2].decode() if place >= 0 else UNKNOWN
            self.found[address] = NAMES.get(code, code)
        return self.found[address]

    def load(self):
        """Read the saved list. Returns False when there is none"""
        try:
            with open(self.path, "rb") as file:
                header = json.loads(file.readline())
                starts, codes = {}, {}
                for family, kind in ((4, "I"), (6, "Q")):
                    starts[family] = array(kind)
                    starts[family].fromfile(file, header[str(family)])
                    codes[family] = file.read(header[str(family)] * 2)
        except (OSError, ValueError, KeyError, EOFError):
            return False
        self.starts, self.codes, self.found, self.month = starts, codes, {}, header["month"]
        return True

    def read_csv(self, lines, month):
        """Build the list from DB-IP rows: first address, last address, country"""
        starts, codes = {4: array("I"), 6: array("Q")}, {4: bytearray(), 6: bytearray()}
        next_free = {4: 0, 6: 0}

        def add(family, start, code):
            if starts[family] and start <= starts[family][-1]:
                codes[family][-2:] = code  # IPv6 ranges with the same first half: the last one is the big one
            elif codes[family][-2:] != code:
                starts[family].append(start)
                codes[family].extend(code)

        for first, last, code in csv.reader(lines):
            family, number = to_number(first)
            if number > next_free[family]:
                add(family, next_free[family], UNKNOWN.encode())  # A hole that belongs to nobody
            add(family, number, code.encode("ascii"))
            next_free[family] = to_number(last)[1] + 1
        for family, end in ((4, 1 << 32), (6, 1 << 64)):
            if next_free[family] < end:
                add(family, next_free[family], UNKNOWN.encode())
        if not starts[4]:
            raise ValueError("The list is empty")
        self.starts, self.codes = starts, {family: bytes(text) for family, text in codes.items()}
        self.found, self.month = {}, month

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".new")
        with open(temporary, "wb") as file:
            header = {"month": self.month, "4": len(self.starts[4]), "6": len(self.starts[6])}
            file.write(json.dumps(header).encode() + b"\n")
            for family in (4, 6):
                self.starts[family].tofile(file)
                file.write(self.codes[family])
        temporary.replace(self.path)

    def download(self):
        """Get the newest list. A new one comes out every month"""
        today = date.today()
        for day in (today, today.replace(day=1) - timedelta(days=1)):
            month = f"{day:%Y-%m}"
            try:
                request = urllib.request.Request(LIST_URL.format(month), headers={"User-Agent": "NetworkScanner/1.0"})
                with urllib.request.urlopen(request, timeout=60) as response:
                    packed = response.read(LARGEST_DOWNLOAD)
                text = gzip.GzipFile(fileobj=io.BytesIO(packed)).read(LARGEST_LIST).decode("ascii")
                self.read_csv(io.StringIO(text), month)
                self.save()
                return
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise CountryError(f"The list site refused: error {error.code}. Try again later.")
            except (OSError, ValueError, EOFError) as error:
                raise CountryError(f"The country list was not downloaded: {error}")
        raise CountryError("There is no new country list yet. Try again later.")
