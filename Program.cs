using L4_Scanner.Scan;

namespace L4_Scanner
{
    internal class Program
    {
        private static void Main(string[] args)
        {
            var scan = new TcpScan([443, 80, 8080], "www.vutbr.cz");

            scan.start_scan();
        }

    }

}