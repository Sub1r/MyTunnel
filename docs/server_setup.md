# Ubuntu WireGuard Server Setup Guide (Reference Only)

> **Note:** This document is a beginner-friendly reference for setting up your future Ubuntu Server WireGuard endpoint. No remote deployment or server provisioning is performed by the MyTunnel desktop app.

---

## Plain-English Networking Concepts

- **Public vs. Private Key (Like a Padlock & Key)**: Your server and your Windows PC each have a **Private Key** (kept strictly secret on that machine) and a **Public Key** (safe to share). Each side encrypts packets using the other's Public Key so only the matching Private Key can unlock them.
- **IP Addresses (`10.8.0.1` vs. Public IP)**: Your VPS has a real internet **Public IP** (e.g., `<SERVER_PUBLIC_IP>`). Inside the encrypted WireGuard tunnel, your server (`10.8.0.1/24`) and Windows PC (`10.8.0.2/32`) talk over private virtual tunnel addresses.
- **Routing (`AllowedIPs`)**: Tells your Windows PC which destinations enter the tunnel. `0.0.0.0/0, ::/0` routes all internet traffic through your server ("full tunnel").
- **NAT (Network Address Translation)**: Lets your Ubuntu server act like a home router—swapping your Windows PC's private tunnel IP (`10.8.0.2`) for the server's public IP before forwarding packets onto the internet.
- **DNS**: Translates names like `example.com` into IP addresses. Setting `DNS = 1.1.1.1` (or your server's local resolver) inside the client config prevents your local ISP from seeing which domains you visit.

---

## 1. Ubuntu Server Prerequisites
- Ubuntu 22.04 LTS or 24.04 LTS VPS with SSH access and `sudo` privileges.
- UDP port `51820` allowed in your cloud provider's firewall / security group.

## 2. Install WireGuard on Ubuntu
```bash
sudo apt update && sudo apt install -y wireguard
```

## 3. Generate Server and Client Keypairs
Run inside `/etc/wireguard` with restricted permissions (`umask 077` prevents other users from reading keys):
```bash
sudo bash -c 'umask 077; wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key'
sudo bash -c 'umask 077; wg genkey | tee /etc/wireguard/client_private.key | wg pubkey > /etc/wireguard/client_public.key'
```
Never paste `server_private.key` or `client_private.key` into chat logs, screenshots, or Git repositories.

## 4. Enable IP Forwarding on Ubuntu
Edit `/etc/sysctl.d/99-wireguard.conf` so the Linux kernel can forward packets between `wg0` and the internet interface:
```ini
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
```
Apply immediately:
```bash
sudo sysctl --system
```

## 5. Configure Server (`/etc/wireguard/wg0.conf`)
Replace `<SERVER_PRIVATE_KEY>`, `<CLIENT_PUBLIC_KEY>`, and `<WAN_INTERFACE>` (check your main network interface name with `ip route show default`, commonly `eth0` or `ens3`):
```ini
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <SERVER_PRIVATE_KEY>

# Enable NAT masquerading on server start/stop
PostUp = ufw route allow in on wg0 out on <WAN_INTERFACE>
PostUp = iptables -t nat -I POSTROUTING -o <WAN_INTERFACE> -j MASQUERADE
PreDown = ufw route delete allow in on wg0 out on <WAN_INTERFACE>
PreDown = iptables -t nat -D POSTROUTING -o <WAN_INTERFACE> -j MASQUERADE

[Peer]
PublicKey = <CLIENT_PUBLIC_KEY>
AllowedIPs = 10.8.0.2/32
```

## 6. Configure Ubuntu Firewall (`ufw`) & Start WireGuard
```bash
sudo ufw allow OpenSSH
sudo ufw allow 51820/udp
sudo ufw enable
sudo systemctl enable --now wg-quick@wg0
sudo wg show
```

## 7. Windows Client Configuration (`mytunnel.conf`)
Use this template on Windows (do **not** add `PreUp`/`PostUp` scripts—MyTunnel blocks them for safety):
```ini
[Interface]
PrivateKey = <CLIENT_PRIVATE_KEY>
Address = 10.8.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
Endpoint = <SERVER_PUBLIC_IP>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

## 8. Connect on Windows
Once Milestones 2–3 are complete in MyTunnel, import `mytunnel.conf` via **Profiles → Import .conf Profile**, review the server metadata, and click **Connect**.
