import nmap


# Create an object to work with nmap
nm = nmap.PortScanner()


# IP address or domain to scan
target = input("Enter IP or Domain: ").strip()

# Check if the input is empty
if target == "":
    print("Error: Target cannot be empty.")
    exit()

# Start the scan:
# -sV — determine service versions
# -sC — run standard NSE scripts
nm.scan(target, arguments="-sV -sC")


# Iterate over all discovered hosts
for host in nm.all_hosts():


    # Output the host's IP address
    print(f"\nHost: {host}")


    # Display the domain name (if available)
    print(f"Name: {nm[host].hostname()}")


    # Shows whether the host is available
    print(f"Status: {nm[host].state()}")


    # Table heading
    print("\n{:<8} {:<10} {:<15} {:<20} {}".format(
        "Port", "Status", "Service", "Program", "Version"
    ))


    # Dividing line
    print("-" * 75)


    # We iterate through all the protocols found
    for proto in nm[host].all_protocols():


        # Iterate through all the discovered ports
        for port in sorted(nm[host][proto].keys()):


            # Get information about the current port
            info = nm[host][proto][port]


            # Displaying information in a table format
            print("{:<8} {:<10} {:<15} {:<20} {}".format(

                port,                   # Port number

                info["state"],                # Port status (open/closed)

                info["name"],                 # Service Name

                info.get("product", "-"),     # Program

                info.get("version", "-")      # Program version

            ))