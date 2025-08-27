# Task 1

## Task 1.a

I created three virtual machines, which are all running FreeBSD 13.4. I
created two virtual networks.
[\[table:VNetwork\]](#table:VNetwork){reference-type="autoref"
reference="table:VNetwork"} and configured the virtual machine as
mentioned in the assignment document.
[\[table:VMachine\]](#table:VMachine){reference-type="autoref"
reference="table:VMachine"}

::: {#table:VNetwork}
     Name        Subnet ID
  ----------- ----------------
   Network 1   192.168.1.0/24
   Network 2   192.168.2.0/24

  : Virtual Network Information
:::

::: {#table:VMachine}
   Virtual Machine Name   Network Interface   Subnet Assigned
  ---------------------- ------------------- -----------------
           VM4                  vnet0         192.168.1.0/24
           VM5                  vnet0         192.168.1.0/24
                                vnet1         192.168.2.0/24
           VM6                  vnet0         192.168.2.0/24

  : Virtual Machine Configuration
:::

![IP address assignment for VM4
(192.168.1.x)](./assets/vm4_ip_info.png){#fig:VM4_IP width="90%"}

![IP address assignment for VM5 on vnet0 (192.168.1.x) and on vnet1
(192.168.2.x)](./assets/vm5_ip_info.png){#fig:VM5_IP width="90%"}

![IP address assignment for VM6
(192.168.2.x)](./assets/vm6_ip_info.png){#fig:VM6_IP width="90%"}

## Task 1.b

Edit `/etc/rc.conf` to enable IP forwarding at boot time.

``` text
  # /etc/rc.conf
  gateway_enable="YES" 
```

To enable IP forwarding now:

``` text
  # sysctl net.inet.ip.forwarding=1
```

Configure the gateway for VM4 and VM6reverse dns lookup sudo pkg install
-y python3 py3-pip using the `route` command:

For vm1:

``` text
  # route add -net <vm6's subnet id> <vm5's ip address on interface 0>
```

For vm2:

``` text
  # route add -net <vm6's subnet id> <vm5's ip address on interface 1>
```

[\[fig:VM4_tr\]](#fig:VM4_tr){reference-type="autoref"
reference="fig:VM4_tr"} and
[\[fig:VM6_tr\]](#fig:VM6_tr){reference-type="autoref"
reference="fig:VM6_tr"} shows the output of `ping` and `traceroute`
after ip forwarding is setup.

![Traceroute output from VM4 to VM6 after enabling IP
forwarding](./assets/vm4_tr.png){#fig:VM4_tr width="90%"}

![Traceroute output from VM6 to VM4 after enabling IP
forwarding](./assets/vm6_tr.png){#fig:VM6_tr width="90%"}

## Task 1.c

Apache24 was installed and configured on VM6, and
[\[fig:VM6_Apache\]](#fig:VM6_Apache){reference-type="autoref"
reference="fig:VM6_Apache"} shows the service running successfully.

![Apache24 running on VM6](./assets/vm6_apache.png){#fig:VM6_Apache
width="90%"}

## Task 1.d

To restrict access only to port 80, I added the following rules to
`/etc/pf.conf`.

<figure>
<pre class="text"><code>    set skip on lo0   # Don&#39;t filter for loopback
    vtnet0 = &quot;vtnet0&quot; # Interface connected to Network 1 
    vtnet1 = &quot;vtnet1&quot; # Interface connected to Network 2
    block all
    pass in on $vtnet0 all to port { 80 }
    pass out on $vtnet1 all to port { 80 }</code></pre>
<figcaption>Rules added to <code>/etc/pf.conf</code></figcaption>
</figure>

![`tcpdump` of VM5](./assets/vm5_tcpdump.png){#fig:vm5_tcpdump
width="90%"}

![`tcpdump` of VM6](./assets/vm6_tcpdump.png){#fig:vm6_tcpdump
width="90%"}

![`pdfctl -s info` of VM5](./assets/vm5_pfctl.png){#fig:vm5_pfctl_info
width="90%"}

# Task 2

## Load Kernel Module

Copy the file from `kernel_hook` into FreeBSD 13.4 Virtual Machine.

``` text
  $ fetch ftp://ftp.freebsd.org/pub/FreeBSD/releases/amd64/13.4-RELEASE/
  $ tar xznf -C / src.txz
  $ # cd to directory of kernel module
  $ sudo make
  $ sudo make load # To Unload the kernel module
  $ sudo kldstat   # To check if the kernel module has loaded
  $ sudo make unload # To Unload the kernel module
```

## Testing Kernel Module: 

We will use two type of HTTP requests
[\[listing:http_test_1\]](#listing:http_test_1){reference-type="autoref"
reference="listing:http_test_1"} and
[\[listing:http_test_2\]](#listing:http_test_2){reference-type="autoref"
reference="listing:http_test_2"} to test our 'lkm_netfilter' kernel
module.

Assumptions:

-   No packet filtering is enabled while using this kernel module

-   We can extend this module by adding more complex logic to block more
    packets.

<figure id="listing:http_test_2">
<pre class="text"><code>    GET /index.html HTTP/1.1
    Host: example.com
    User-Agent: Curl/1.0
    Accept: text/html</code></pre>
<figcaption>HTTP request test 1</figcaption>
</figure>

<figure id="listing:http_test_1">
<pre class="text"><code>    GET /index.html HTTP/1.1
    Host: blocking.com
    User-Agent: Curl/1.0
    Accept: text/html</code></pre>
<figcaption>HTTP request test 2</figcaption>
</figure>

![Output of `dmesg` on VM5, when HTTP request test 1 is
sent](./assets/vm5_dmesg_1.png){#fig:vm5_dmesg_1 width="90%"}

![Output of `dmesg` on VM5, when HTTP request test 2 is
sent](./assets/vm5_dmesg_2.png){#fig:vm5_dmesg_2 width="90%"}
