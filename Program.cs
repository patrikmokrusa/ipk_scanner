using L4_Scanner.Scan;
using System;
using System.Linq.Expressions;
using CommandLine;
using System.Net.Sockets;

using System.Xml.Linq;

namespace L4_Scanner
{
    class Program
    {
        private static void Main(string[] args)
        {
            var opts = new Options();
            //CommandLine.Parser.Default.ParseArguments(args, typeof(opts));
            var result = Parser.Default.ParseArguments<Options>(args).WithParsed(parsed => opts = parsed);

            if (result.Tag == ParserResultType.NotParsed)
            {
                //Console.WriteLine("Error");
                return;
            }

            Console.WriteLine(opts.Interface);

            var TcpPortList = new List<int>();
            if (opts.TcpPorts != null)
            {
                foreach (var port in opts.TcpPorts.Split(","))
                {
                    TcpPortList.Add(int.Parse(port));
                    
                }
            }
            TcpPortList.ForEach( item => Console.WriteLine(item));


            var UdpPortList = new List<int>();
            if (opts.UdpPorts != null)
            {
                foreach (var port in opts.UdpPorts.Split(","))
                {
                    UdpPortList.Add(int.Parse(port));

                }

            }
            UdpPortList.ForEach(item => Console.WriteLine(item));
            Console.WriteLine(opts.WaitTime);
            Console.WriteLine(opts.Target);

            //Console.ReadLine();





            Adapter adapter = new Adapter();
            if (opts.Interface == null)
            {
                //adapter.GetAdapterInfo();
                //adapter.PrintDevices();
                adapter.PrintAdapterNames();
                return;
            }
            if (adapter.Names.Contains(opts.Interface) == false)
            {
                Console.WriteLine("Adapter not found");
                return;
            }


            //System.Net.Sockets.Socketlmpl.DefaultConnectTimeout = opts.WaitTime;

            Console.WriteLine("Starting scan ...");
            var tcpScan = new TcpScan(TcpPortList.ToArray(), opts.Target, adapter.GetDevice(opts.Interface), opts.WaitTime, adapter.GetAdapterIp(opts.Interface));
            tcpScan.start_scan();

            //var udpScan = new UdpScan(UdpPortList.ToArray(), opts.Target, adapter.GetAdapterIp(opts.Interface), opts.WaitTime);
            //udpScan.start_scan();


        }
        

    }

    public class Options
    {
        [Option('i', "interface",Required = false, HelpText = "Name of an interface to use for scanning.", Default = null)]
        public string? Interface { get; set; }

        [Option('t', "pt", HelpText = "Ports to scan via TCP protocol.")]
        public string? TcpPorts { get; set; }

        [Option('u', "pu", HelpText = "Ports to scan via UDP protocol.")]
        public string? UdpPorts { get; set; }

        [Option('w', "wait", HelpText = "Time to wait for a response.", Default = 5000)]
        public int WaitTime { get; set; }

        [Value(0, Required = false, HelpText = "IP-address or hostname to scan.", MetaName = "IP-address", Default = null)]
        public string? Target { get; set; }


    }
}
