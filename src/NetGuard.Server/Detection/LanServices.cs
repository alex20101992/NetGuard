using System.Net;
using System.Net.Sockets;

namespace NetGuard.Server.Detection;

/// <summary>
/// Ce înseamnă traficul din rețeaua locală: serviciul de pe un port (SSDP, SMB, Delivery Optimization…), cât de util e
/// pentru o stație de lucru și ce se poate face cu el. Nivelurile de utilitate:
///  necesar – fără el stația nu funcționează normal în rețea (DHCP, DNS, domeniu);
///  util – folosit des și legitim (partajări, imprimante, actualizări între stații);
///  optional – descoperirea dispozitivelor și alte facilități de confort; poate fi oprit fără efecte la birou;
///  nerecomandat – protocol vechi sau ușor de abuzat (otrăvire de nume, enumerare); de oprit unde nu e folosit;
///  risc – acces de la distanță la stație; trebuie să fie folosit conștient, altfel blocat;
///  necunoscut – port fără descriere (de verificat aplicația).
/// </summary>
public static class LanServices
{
    public sealed record LanService(string Name, string Description, string Usefulness, string Advice, string? WindowsService = null, string? WindowsServiceLabel = null);

    private static readonly Dictionary<int, LanService> Ports = new()
    {
        [53] = new("DNS", "Rezolvarea numelor (routerul sau serverul DNS al rețelei).", "necesar", "Nu bloca: fără DNS stația nu mai deschide site-uri. NetGuard folosește oricum filtrul DNS local."),
        [67] = new("DHCP (server)", "Primirea adresei IP de la router / serverul DHCP.", "necesar", "Nu bloca: stația își pierde adresa IP la reînnoire."),
        [68] = new("DHCP (client)", "Răspunsurile serverului DHCP către stație.", "necesar", "Nu bloca."),
        [88] = new("Kerberos", "Autentificarea în domeniul Active Directory.", "necesar", "Necesar pe stațiile din domeniu, către controlerele de domeniu."),
        [123] = new("NTP", "Sincronizarea orei.", "necesar", "Nu bloca: ora greșită strică autentificarea și certificatele."),
        [135] = new("RPC (Endpoint Mapper)", "Apeluri de administrare Windows (WMI, DCOM, domeniu).", "util", "Necesar către controlerele de domeniu și serverele de administrare; de la alte stații de lucru e suspect (mișcare laterală)."),
        [137] = new("NetBIOS – nume", "Rezolvarea numelor prin NetBIOS (Windows vechi).", "nerecomandat", "Protocol învechit, folosit pentru enumerare și otrăvirea numelor. Dezactivează NetBIOS peste TCP/IP pe placa de rețea dacă nu ai echipamente vechi."),
        [138] = new("NetBIOS – datagrame", "Anunțuri „Network Neighborhood” (Windows vechi).", "nerecomandat", "La fel ca NetBIOS-nume: de oprit unde nu e nevoie."),
        [139] = new("NetBIOS – sesiune (SMB vechi)", "Partajări de fișiere prin NetBIOS.", "nerecomandat", "Înlocuit de SMB direct (445). De blocat dacă nu ai echipamente vechi."),
        [161] = new("SNMP", "Monitorizarea echipamentelor (imprimante, switch-uri, UPS).", "optional", "Util doar pentru aplicațiile de monitorizare / driverele de imprimantă care citesc starea."),
        [389] = new("LDAP", "Interogarea directorului Active Directory.", "necesar", "Necesar către controlerele de domeniu."),
        [443] = new("HTTPS local", "Interfață web a unui echipament (router, NAS, imprimantă) sau aplicație internă.", "util", "Normal către echipamentele administrate; verifică aplicația dacă destinația e o altă stație de lucru."),
        [80] = new("HTTP local", "Interfață web a unui echipament sau aplicație internă (necriptat).", "util", "Normal către imprimante / routere; datele circulă necriptat."),
        [445] = new("SMB (partajări de fișiere)", "Dosare partajate, imprimante partajate, politici de domeniu.", "util", "Necesar către serverele de fișiere și controlerele de domeniu. Între stații de lucru e calea preferată de ransomware pentru a se răspândi: blochează intrarea pe 445 dacă stația nu partajează dosare."),
        [465] = new("SMTP securizat", "Trimitere e-mail către un server de e-mail local.", "util", "Normal dacă rețeaua are server de e-mail propriu."),
        [515] = new("LPD (imprimare)", "Imprimare către imprimante de rețea (protocol vechi).", "util", "Necesar doar dacă imprimanta e configurată cu LPD."),
        [631] = new("IPP (imprimare)", "Imprimare către imprimante de rețea.", "util", "Necesar pentru imprimantele adăugate prin IPP."),
        [636] = new("LDAPS", "LDAP criptat către Active Directory.", "necesar", "Necesar către controlerele de domeniu."),
        [1433] = new("Microsoft SQL Server", "Bază de date (aplicații de contabilitate, ERP).", "util", "Normal către serverul bazei de date; o stație de lucru care primește conexiuni pe 1433 are un SQL Server instalat – verifică."),
        [1688] = new("KMS (activare Windows/Office)", "Activarea licențelor prin serverul KMS.", "util", "Necesar către serverul KMS al organizației."),
        [1900] = new("SSDP / UPnP (descoperire dispozitive)", "Windows caută și anunță televizoare, routere, imprimante și media playere din rețea (multicast 239.255.255.250).",
            "optional", "Trafic de „zgomot” fără folos la birou; UPnP a fost folosit pentru atacuri. Poți dezactiva serviciul „SSDP Discovery” (dispar din „Rețea” dispozitivele media) sau bloca portul 1900 UDP.",
            "SSDPSRV", "SSDP Discovery"),
        [2869] = new("UPnP Device Host", "Stația se anunță ea însăși ca dispozitiv UPnP.", "optional", "Inutil pe o stație de lucru; poate fi oprit.", "upnphost", "UPnP Device Host"),
        [3268] = new("Catalog global AD", "Căutări în tot Active Directory.", "necesar", "Necesar către controlerele de domeniu."),
        [3306] = new("MySQL / MariaDB", "Bază de date.", "util", "Normal către serverul bazei de date."),
        [3389] = new("Remote Desktop (RDP)", "Control de la distanță al stației.", "risc", "Folosit legitim de IT, dar și de atacatori pentru a se muta între stații. Permite RDP doar de la stațiile administratorilor; blochează intrarea pe 3389 în rest."),
        [3702] = new("WS-Discovery", "Descoperirea imprimantelor, scanerelor și a calculatoarelor din „Rețea”.", "optional", "Util la adăugarea imprimantelor; altfel doar zgomot. Serviciul „Function Discovery Resource Publication” anunță stația.",
            "FDResPub", "Function Discovery Resource Publication"),
        [5040] = new("Connected Devices Platform", "Sincronizare între dispozitivele Windows ale utilizatorului (Phone Link, „Continuă pe PC”).", "optional", "Fără folos la birou."),
        [5353] = new("mDNS (Bonjour)", "Descoperirea dispozitivelor după nume (.local): imprimante, Chromecast, Apple.", "optional", "Util pentru unele imprimante; altfel zgomot. Poate fi folosit pentru otrăvirea numelor."),
        [5355] = new("LLMNR", "Rezolvarea numelor fără DNS (broadcast).", "nerecomandat", "Folosit de atacatori pentru a fura parole (otrăvire LLMNR / Responder). Dezactivează prin politica de grup „Turn off multicast name resolution”."),
        [5357] = new("WSDAPI (dispozitive web)", "Comunicarea cu imprimante / scanere descoperite prin WS-Discovery.", "optional", "Necesar doar pentru scanerele / imprimantele WSD."),
        [5432] = new("PostgreSQL", "Bază de date.", "util", "Normal către serverul bazei de date."),
        [5985] = new("WinRM (PowerShell la distanță)", "Administrare de la distanță prin PowerShell.", "risc", "Permite doar de la serverele / stațiile de administrare."),
        [5986] = new("WinRM HTTPS", "Administrare de la distanță prin PowerShell (criptat).", "risc", "Permite doar de la serverele / stațiile de administrare."),
        [7680] = new("Delivery Optimization (actualizări între stații)", "Stațiile își trimit între ele bucăți din actualizările Windows și Microsoft Store, ca să nu le descarce fiecare de pe internet.",
            "util", "Reduce traficul de internet la actualizări. Dacă nu vrei transfer între stații, setează „Delivery Optimization → Download Mode = Bypass/HTTP only” prin politica de grup sau blochează portul 7680 TCP."),
        [8008] = new("Google Cast (HTTP)", "Chromecast / televizoare cu Google Cast.", "optional", "Fără folos la birou."),
        [8009] = new("Google Cast", "Chromecast / televizoare cu Google Cast.", "optional", "Fără folos la birou."),
        [8530] = new("WSUS", "Actualizări Windows de pe serverul WSUS al organizației.", "necesar", "Necesar dacă stațiile iau actualizările din WSUS."),
        [8531] = new("WSUS (HTTPS)", "Actualizări Windows de pe serverul WSUS al organizației.", "necesar", "Necesar dacă stațiile iau actualizările din WSUS."),
        [9100] = new("Imprimare directă (RAW / JetDirect)", "Trimiterea documentelor la imprimanta de rețea.", "util", "Necesar pentru imprimantele de rețea."),
        [10243] = new("Partajare media Windows", "Windows Media Player partajează muzică / video în rețea.", "optional", "Fără folos la birou.", "WMPNetworkSvc", "Windows Media Player Network Sharing"),
        [21] = new("FTP", "Transfer de fișiere necriptat.", "nerecomandat", "Parolele circulă necriptat; folosește SFTP / partajări."),
        [22] = new("SSH", "Administrare / transfer securizat (routere, servere Linux, NAS).", "util", "Normal de la stațiile IT; pe o stație de lucru care primește SSH – verifică."),
        [23] = new("Telnet", "Administrare necriptată (echipamente vechi).", "risc", "Parolele circulă necriptat. De evitat."),
        [25] = new("SMTP", "Trimitere e-mail către serverul local.", "util", "Normal doar către serverul de e-mail; altfel poate fi un program care trimite spam."),
        [57621] = new("Spotify (descoperire LAN)", "Spotify caută alte dispozitive Spotify din rețea.", "optional", "Fără folos la birou."),
    };

    public static LanService Describe(int port, string protocol)
    {
        if (Ports.TryGetValue(port, out var s)) return s;
        if (port is >= 49152 and <= 65535)
            return new("Port dinamic", "Port temporar ales de Windows (RPC dinamic, transfer de fișiere, aplicații).", "necunoscut",
                "Nu are un serviciu fix: vezi aplicația care a deschis conexiunea. Blochează aplicația, nu portul.");
        if (port is >= 1024)
            return new($"Port {port}/{protocol.ToUpperInvariant()}", "Port folosit de o aplicație (nu de un serviciu standard Windows).", "necunoscut",
                "Verifică aplicația: dacă nu e cunoscută, blochează-i accesul la rețea.");
        return new($"Port {port}/{protocol.ToUpperInvariant()}", "Serviciu standard fără descriere în NetGuard.", "necunoscut", "Verifică aplicația și echipamentul de la acea adresă.");
    }

    /// <summary>Tipul adresei: privată (unicast), multicast sau broadcast; null = adresă de internet / loopback.</summary>
    public static string? Kind(string address)
    {
        if (!IPAddress.TryParse(address, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return null;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] >= 224 && b[0] <= 239) return "multicast";
            if (b is [255, 255, 255, 255]) return "broadcast";
            if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
                return b[3] == 255 ? "broadcast" : "local";
            return null;
        }
        if (ip.IsIPv6Multicast) return "multicast";
        if (ip.IsIPv6LinkLocal || ip.IsIPv6UniqueLocal || ip.IsIPv6SiteLocal) return "local";
        return null;
    }

    /// <summary>Nume cunoscute pentru adresele multicast folosite de Windows.</summary>
    public static string? WellKnownAddress(string address) => address switch
    {
        "239.255.255.250" or "ff02::c" => "Grup multicast SSDP / UPnP (toate dispozitivele)",
        "224.0.0.251" or "ff02::fb" => "Grup multicast mDNS / Bonjour",
        "224.0.0.252" or "ff02::1:3" => "Grup multicast LLMNR",
        "224.0.0.1" or "ff02::1" => "Toate dispozitivele din rețea",
        "224.0.0.22" or "ff02::16" => "Grup IGMP / MLD (abonări multicast)",
        "255.255.255.255" => "Broadcast (toată rețeaua)",
        _ => null
    };

    /// <summary>Ordinea de afișare: ce e mai important de privit (risc) primul.</summary>
    public static int Rank(string usefulness) => usefulness switch
    {
        "risc" => 0, "nerecomandat" => 1, "necunoscut" => 2, "optional" => 3, "util" => 4, "necesar" => 5, _ => 6
    };
}
