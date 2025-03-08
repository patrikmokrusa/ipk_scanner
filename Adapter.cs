using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading.Tasks;
using SharpPcap;
using SharpPcap.LibPcap;

namespace L4_Scanner
{
    
    public class Adapter
    {
        public List<string> Names;
        public List<string> Ip;
        public List<ILiveDevice> Devices;
        
        public Adapter()
        {
            var nameList = new List<string>();
            var ipList = new List<string>();
            var devList = new List<ILiveDevice>();

            var devices = CaptureDeviceList.Instance;
            foreach (var devv in devices)
            {
                var dev = devv as LibPcapLiveDevice;
                if (dev.Interface.Addresses.Count != 0)
                {
                    
                    if (dev.Interface.FriendlyName == null)
                    {
                        nameList.Add("loopback");
                        ipList.Add("127.0.0.1");
                    }
                    else
                    {
                        nameList.Add(dev.Interface.FriendlyName);
                        ipList.Add(dev.Interface.Addresses[0].Addr.ToString());
                    }
                    //Console.WriteLine(dev.Interface.Addresses[0].Addr.ToString());
                    
                    devList.Add(devv);
                }
            }

            Names = nameList;
            Ip = ipList;
            Devices = devList;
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

        public ILiveDevice GetDevice(string name)
        {
            if (Names.Contains(name))
            {
                return Devices[Names.IndexOf(name)];
            }
            else
            {
                return null;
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

        public void PrintDevices()
        {
            var devices = CaptureDeviceList.Instance;

            foreach (LibPcapLiveDevice dev in devices)
            {
                Console.WriteLine(dev.Interface.FriendlyName);
            }
        }
    }
}
