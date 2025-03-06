using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading.Tasks;

namespace L4_Scanner
{
    
    public class Adapter
    {
        public List<string> Names;
        public List<string> Ip;
        //public Dictionary<string, string> IpDict;
        public Adapter()
        {
            var nameList = new List<string>();
            var ipList = new List<string>();
            var ads = NetworkInterface.GetAllNetworkInterfaces();
            foreach (var ad in ads)
            {
                nameList.Add(ad.Name);

                foreach (var ip in ad.GetIPProperties().UnicastAddresses)
                {
                    if (ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        ipList.Add(ip.Address.ToString());
                    }
                }
            }

            Names = nameList;
            Ip = ipList;
        }

        public void PrintAdapterNames()
        {
            for (int i = 0; i < Names.Count; i++)
            {
                Console.WriteLine(Names[i] + " : " + Ip[i]);
            }
        }

        public string GetAdapterIp(string name)
        {
            if (Names.Contains(name))
            {
                return Ip[Names.IndexOf(name)];
            }
            else
            {
                return "Adapter not found";
            }
        }

        public void GetAdapterInfo()
        {
            var adapter = NetworkInterface.GetAllNetworkInterfaces();
            foreach (var ni in adapter)
            {
                Console.WriteLine("++++++++++++++++++++++++++++++++++++++++++");
                Console.WriteLine($"Name: {ni.Name}");
                Console.WriteLine($"Description: {ni.Description}");
                Console.WriteLine($"TYPE: {ni.NetworkInterfaceType}");
                foreach (var ip in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        Console.WriteLine(ip.Address.ToString());
                    }
                }

                Console.WriteLine("++++++++++++++++++++++++++++++++++++++++++\n");
            }
        }
    }
}
