using System.Net;
using System.Threading;
namespace L4_Scanner.Scan;

public class Scanner(int[] portsVal, string ipVal, string adapterAdress, int wait)
{
    public string Ip = DnsCheck(ipVal);
    public int[] Ports = portsVal;
    public int TimeoutVal = wait;
    public string adapterAdress = adapterAdress;

    protected async void ThrowOnTime()
    {
        Thread.Sleep(TimeoutVal);
        throw new TimeoutException();
        return;
    }

    private static string DnsCheck(string adress)
    {
        var dns_ip = Dns.GetHostEntry(adress).AddressList[0];
        Console.WriteLine("connecting to: " + dns_ip.ToString());
        return dns_ip.ToString();
    }
}