using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using PacketDotNet;
using PacketDotNet.Tcp;
using SharpPcap;
using SharpPcap.LibPcap;
using ProtocolType = PacketDotNet.ProtocolType;


namespace L4_Scanner.Scan;

public class TcpScan(int[] portsVal, string ipVal, ILiveDevice device, int wait, string deviceIp)
    : Scanner(portsVal, ipVal, device, wait)
{
    public void start_scan()
    {
        foreach (var port in Ports)
        {
            Device.Open();
            try
            {
                SendAndRecieve(port);
                Console.WriteLine($"{port}/tcp open\n");
            }
            catch (Exception e)
            {
                Console.WriteLine(e);
                throw e;
                if (e.Message == "DIDNT GET SYN ACK PACKET!")
                {
                    try
                    {
                        // Try again
                        SendAndRecieve(port);
                        Console.WriteLine($"{port}/tcp open\n");
                    }
                    catch (Exception e2)
                    {
                        Console.WriteLine($"{port}/tcp filtered\n");
                    }
                    
                }
                else
                {
                    Console.WriteLine($"{port}/tcp closed\n");
                }
            }
            finally
            {
                Device.Close();
            }
        }
    }

    private void SendAndRecieve(int port)
    {
        var capDev = Device as LibPcapLiveDevice;


        byte[] MAC = new byte[] { 0x00, 0xEB, 0xD8, 0x23, 0x62, 0x46 }; //TODO: get mac address from device


        var sendbuffer = CreateSYNPacket(deviceIp, GetAvailablePort(), Ip, port,
            capDev.Interface.MacAddress.GetAddressBytes(),
            MAC);

        Device.SendPacket(sendbuffer);

        PacketCapture e;

        Device.GetNextPacket(out e); // packet i sent
        Device.GetNextPacket(out e); // packet i received



        if (IsSynAckPacket(e))
        {
            Console.WriteLine("GOT SYN ACK PACKET");
        }
        else
        {
            Console.WriteLine("DIDNT GET SYN ACK PACKET!");
            throw new Exception("DIDNT GET SYN ACK PACKET!");
        }
    }

    private bool IsSynAckPacket(PacketCapture packetCapture)
    {
        var packet = Packet.ParsePacket(LinkLayers.Ethernet, packetCapture.GetPacket().Data);
        var tcpPacket = packet.Extract<TcpPacket>();

        return tcpPacket is { Synchronize: true, Acknowledgment: true };
    }

    public byte[] CreateSYNPacketPacket(string sourceIp, int sourcePort, string destIp, int destPort, byte[] sourceMac,
        byte[] destMac)
    {
        // Create Ethernet header
        var ethernetPacket = new EthernetPacket(new PhysicalAddress(sourceMac), new PhysicalAddress(destMac),
            EthernetType.IPv4);

        // Create IP header
        var ipPacket = new IPv4Packet(IPAddress.Parse(sourceIp), IPAddress.Parse(destIp))
        {
            Protocol = ProtocolType.Tcp,
            TimeToLive = 128
        };


        // Create TCP header
        var tcpPacket = new TcpPacket((ushort)sourcePort, (ushort)destPort)
        {
            Synchronize = true
        };

        // Combine headers
        ipPacket.PayloadPacket = tcpPacket;
        ethernetPacket.PayloadPacket = ipPacket;

        // Calculate checksums
        tcpPacket.UpdateTcpChecksum();
        ipPacket.UpdateIPChecksum();

        return ethernetPacket.Bytes;
    }

    public byte[] CreateSYNPacket(string sourceIp, int sourcePort, string destIp, int destPort, byte[] sourceMac, byte[] destMac)
    {
        byte[] packet = new byte[14 + 20 + 20]; // Ethernet header (14 bytes) + IP header (20 bytes) + TCP header (20 bytes)

        // Ethernet header
        Array.Copy(destMac, 0, packet, 0, 6); // Destination MAC
        Array.Copy(sourceMac, 0, packet, 6, 6); // Source MAC
        packet[12] = 0x08; // Ethernet type (IPv4)
        packet[13] = 0x00;
        // IP header
        packet[14] = 0x45; // Version (4) + IHL (5)
        packet[15] = 0x00; // DSCP + ECN
        packet[16] = 0x00; // Total length (high byte)
        packet[17] = 0x28; // Total length (low byte)
        packet[18] = 0x00; // Identification (high byte)
        packet[19] = 0x00; // Identification (low byte)
        packet[20] = 0x40; // Flags (DF) + Fragment offset (high byte)
        packet[21] = 0x00; // Fragment offset (low byte)
        packet[22] = 0x80; // TTL
        packet[23] = 0x06; // Protocol (TCP)
        packet[24] = 0x00; // Header checksum (high byte, to be calculated)
        packet[25] = 0x00; // Header checksum (low byte, to be calculated)
        Array.Copy(IPAddress.Parse(sourceIp).GetAddressBytes(), 0, packet, 26, 4); // Source IP
        Array.Copy(IPAddress.Parse(destIp).GetAddressBytes(), 0, packet, 30, 4); // Destination IP

        // TCP header
        packet[34] = (byte) (sourcePort >> 8); // Source port (high byte)
        packet[35] = (byte) (sourcePort & 0xFF); // Source port (low byte)
        packet[36] = (byte) (destPort >> 8); // Destination port (high byte)
        packet[37] = (byte) (destPort & 0xFF); // Destination port (low byte)
        packet[38] = 0x00; // Sequence number (high byte)
        packet[39] = 0x00; // Sequence number
        packet[40] = 0x00; // Sequence number
        packet[41] = 0x00; // Sequence number (low byte)
        packet[42] = 0x00; // Acknowledgment number (high byte)
        packet[43] = 0x00; // Acknowledgment number
        packet[44] = 0x00; // Acknowledgment number
        packet[45] = 0x00; // Acknowledgment number (low byte)
        packet[46] = 0x50; // Data offset (5) + Reserved
        packet[47] = 0x02; // Flags (SYN)
        packet[48] = 0x72; // Window size (high byte)
        packet[49] = 0x10; // Window size (low byte)
        packet[50] = 0x00; // Checksum (high byte, to be calculated)
        packet[51] = 0x00; // Checksum (low byte, to be calculated)
        packet[52] = 0x00; // Urgent pointer (high byte)
        packet[53] = 0x00; // Urgent pointer (low byte)

        // Calculate IP checksum
        ushort ipChecksum = CalculateChecksum(packet, 14, 20);
        packet[24] = (byte) (ipChecksum >> 8);
        packet[25] = (byte) (ipChecksum & 0xFF);

        // Calculate TCP checksum
        ushort tcpChecksum = CalculateTcpChecksum(packet, 26, 20);
        packet[50] = (byte) (tcpChecksum >> 8);
        packet[51] = (byte) (tcpChecksum & 0xFF);

        return packet;
    }

    private ushort CalculateChecksum(byte[] buffer, int offset, int length)
    {
        uint sum = 0;
        for (int i = offset; i < offset + length; i += 2)
        {
            sum += (uint)((buffer[i] << 8) | buffer[i + 1]);
        }
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (ushort)~sum;
    }

    private ushort CalculateTcpChecksum(byte[] buffer, int ipOffset, int tcpLength)
    {
        uint sum = 0;

        // Pseudo-header
        // Source IP address
        sum += (uint)((buffer[ipOffset] << 8) | buffer[ipOffset + 1]);
        sum += (uint)((buffer[ipOffset + 2] << 8) | buffer[ipOffset + 3]);
        // Destination IP address
        sum += (uint)((buffer[ipOffset + 4] << 8) | buffer[ipOffset + 5]);
        sum += (uint)((buffer[ipOffset + 6] << 8) | buffer[ipOffset + 7]);
        // Protocol (TCP)
        sum += 0x06;
        // TCP length
        sum += (uint)tcpLength;

        // TCP header and data
        for (int i = ipOffset + 20; i < ipOffset + 20 + tcpLength; i += 2)
        {
            if (i + 1 < buffer.Length)
            {
                sum += (uint)((buffer[i] << 8) | buffer[i + 1]);
            }
            else
            {
                sum += (uint)(buffer[i] << 8);
            }
        }

        // Fold 32-bit sum to 16 bits
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }
}
