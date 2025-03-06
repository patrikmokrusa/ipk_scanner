using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace L4_Scanner.Scan;

public class TcpScan(int[] portsVal, string ipVal, string adapterAdress, int wait) : Scanner(portsVal, ipVal, adapterAdress, wait)
{
    public void start_scan()
    {
        
        foreach (var port in Ports)
        {
            //DnsEndPoint endPoint = new DnsEndPoint(Ip, port);
            
            Socket Soc = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            Soc.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);

            Soc.Bind(new IPEndPoint(IPAddress.Parse(adapterAdress), 0));

            try
            {  
                
                SocketBeginWrap(Soc, Ip, port);



                Console.WriteLine($"{port}/tcp open\n");
                
            }
            catch (Exception e)
            {
                if (e is TimeoutException) // try again
                {
                    try
                    {
                        SocketBeginWrap(Soc, Ip, port);

                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"{port}/tcp filtered\n");
                    }
                }
                else
                {
                    Console.WriteLine($"{port}/tcp closed\n");
                    Console.WriteLine(e);
                }
            }
            Soc.Dispose();

        }
    
    }

    private void SocketBeginWrap(Socket socket, string ip, int port)
    {
        //var dns_ip = Dns.GetHostEntry(Ip).AddressList[0];
        var endpoint = new IPEndPoint(IPAddress.Parse(ip), port);

        //var result = socket.BeginConnect(Ip, port, null, null);

        
        var localEndPoint = (IPEndPoint)socket.LocalEndPoint;
        int localPort = localEndPoint.Port;
        


        byte[] sendbuffer = CreateSYNPacket(adapterAdress, localPort, Ip, port);
        socket.SendTo(sendbuffer, endpoint);

        byte[] recieveBuffer = new byte[256];
        var result = socket.BeginReceive(recieveBuffer, 0, recieveBuffer.Length, SocketFlags.None, null, null);
        Console.WriteLine("recieved:" + HexStringToString(BitConverter.ToString(recieveBuffer)));
        if (IsRSTResponse(recieveBuffer) == true)
        {
            Console.WriteLine("GOT RST RESPONSE!");
        }



        bool success = result.AsyncWaitHandle.WaitOne(TimeoutVal, true);

        if (socket.Connected)
        {
            //byte[] sendbuffer = CreateSYNPacket(adapterAdress, 0, Ip.ToString(), port);
            //socket.Send(sendbuffer);
            //Console.WriteLine("sent:" + HexStringToString(BitConverter.ToString(sendbuffer)));

            //byte[] recieveBuffer = new byte[256];
            //socket.Receive(recieveBuffer);
            //Console.WriteLine("recieved:" + HexStringToString(BitConverter.ToString(recieveBuffer)));
            //if (IsRSTResponse(recieveBuffer) == true)
            //{
            //    Console.WriteLine("GOT RST RESPONSE!");
            //}
            //socket.EndConnect(result);

            socket.EndReceive(result);

        }
        else
        {
            socket.Close();
            throw new TimeoutException("Failed to connect");
        }
    }

    public static string HexStringToString(string hexString)
    {
        hexString = hexString.Replace("-", "");
        byte[] bytes = new byte[hexString.Length / 2];
        for (int i = 0; i < hexString.Length; i += 2)
        {
            bytes[i / 2] = Convert.ToByte(hexString.Substring(i, 2), 16);
        }
        return Encoding.ASCII.GetString(bytes);
    }

    public bool IsRSTResponse(byte[] packet)
    {
        // Ensure the packet is at least the size of a TCP header (20 bytes)
        if (packet.Length < 20)
        {
            return false;
        }

        // The flags field is the 13th byte in the TCP header (offset 12)
        byte flags = packet[13];

        // The RST flag is the fourth bit (0x04)
        bool isRST = (flags & 0x04) != 0;

        return isRST;
    }

    public byte[] CreateSYNPacket(string sourceIp, int sourcePort, string destIp, int destPort)
    {
        byte[] packet = new byte[40];

        // Source IP address
        var sourceIpBytes = IPAddress.Parse(sourceIp).GetAddressBytes();
        Array.Copy(sourceIpBytes, 0, packet, 0, sourceIpBytes.Length);

        // Destination IP address
        var destIpBytes = IPAddress.Parse(destIp).GetAddressBytes();
        Array.Copy(destIpBytes, 0, packet, 4, destIpBytes.Length);

        // Zero bits
        packet[8] = 0;

        // Protocol - TCP = 6
        packet[9] = 6;

        // TCP length
        packet[10] = 0;
        packet[11] = 20;

        // Source port
        packet[12] = (byte)(sourcePort >> 8);
        packet[13] = (byte)(sourcePort & 0xFF);

        // Destination port
        packet[14] = (byte)(destPort >> 8);
        packet[15] = (byte)(destPort & 0xFF);

        // Sequence number
        packet[16] = 0;
        packet[17] = 0;
        packet[18] = 0;
        packet[19] = 0;

        // Acknowledgement number
        packet[20] = 0;
        packet[21] = 0;
        packet[22] = 0;
        packet[23] = 0;

        // Data Offset + reserved - the left four bytes = 5 for header length(*four - byte words), the right four bits = 0. The whole byte = 80 in base 10.
        packet[24] = 80;

        // Flags - SYN flag only
        packet[25] = 2;

        // Window size
        packet[26] = 0;
        packet[27] = 255;

        // Checksum - initialized to 0
        packet[28] = 0;
        packet[29] = 0;

        // Urgent pointer
        packet[30] = 0;
        packet[31] = 0;

        // Calculate checksum
        ushort checksum = CalculateChecksum(packet);
        packet[28] = (byte)(checksum >> 8);
        packet[29] = (byte)(checksum & 0xFF);

        return packet;
    }

    private ushort CalculateChecksum(byte[] data)
    {
        int checksum = 0;
        int index = 0;

        while (index < data.Length)
        {
            ushort word = (ushort)((data[index] << 8) + (index + 1 < data.Length ? data[index + 1] : 0));
            checksum += word;
            index += 2;
        }

        while ((checksum >> 16) != 0)
        {
            checksum = (checksum & 0xFFFF) + (checksum >> 16);
        }

        return (ushort)~checksum;
    }


}