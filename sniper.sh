#!/usr/bin/env bash

#Author - chrisdhebert@gmail.com
#Version - 3.2025-11-19

if [ "$EUID" -ne 0 ]
  then echo "Please run sniper.sh as root"
  exit
fi

clear

echo '  _________      .__                     ' 
echo ' /   _____/ ____ |__|_____   ___________ '
echo ' \_____  \ /    \|  \____ \_/ __ \_  __ \'
echo ' /        \   |  \  |  |_> >  ___/|  | \/'
echo '/_______  /___|  /__|   __/ \___  >__|   '
echo '        \/     \/   |__|        \/       '

CWD="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
#Always work from the sniper folder (relative paths like ./nmap, ./eyewitness depend on it)
cd "$CWD" || exit 1

show_help() {
        echo "Usage: $0 [OPTION]"
        echo ""
        echo "SNIPER - Security Network Information Penetration Enumeration and Reporting"
        echo ""
        echo "Options:"
        echo "  --reinit    Reinitialize SNIPER - cleans database and removes all scan files"
        echo "  --help      Display this help and exit"
        echo ""
        echo "If no option is provided, SNIPER runs in normal mode."
        echo ""
        exit 0
}

reinit_sniper() {
        echo "========== SNIPER REINIT =========="

        # Check if msfconsole is running
        if pgrep -f "/usr/bin/msfconsole" > /dev/null; then
                echo "(ERROR) - msfconsole is currently running!"
                echo "(ERROR) - Please close msfconsole before running --reinit"
                echo "(ERROR) - SNIPER reinit aborted"
                exit 1
        fi

        echo "WARNING: This will delete ALL scan data and reinitialize the database!"
        read -p "Are you sure you want to continue? (y/N): " confirm

        case $confirm in
        	[Yy]*)
        		echo "(REINIT) - Reinitializing MSF database..."
		  		msfdb reinit
	
        		echo "(REINIT) - Deleting nmap files..."
        		rm -f $CWD/nmap/*.xml ./nmap/*.gnmap ./nmap/*.nmap 2>/dev/null || true
        		rm -f $CWD/nmap/new/*.xml 2>/dev/null || true
        		rm -f $CWD/nmap/import_complete/*.xml 2>/dev/null || true

        		echo "(REINIT) - Deleting nessus files..."
        		rm -f $CWD/nessus/*.nessus ./nessus/*.xml 2>/dev/null || true
        		rm -f $CWD/nessus/new/*.nessus ./nessus/new/*.xml 2>/dev/null || true
        		rm -f $CWD/nessus/import_complete/*.nessus ./nessus/import_complete/*.xml 2>/dev/null || true

        		echo "(REINIT) - Deleting eyewitness files..."
        		if [ -d "$CWD/eyewitness" ]; then
        			rm -rf $CWD/eyewitness/* 2>/dev/null || true
		   			rm -f $CWD/geckodriver.log
					rm -f $CWD/gowitness.sqlite3
					rm -rf $CWD/screenshots
        		fi

        		echo "(REINIT) - SNIPER reinitialization complete!"
        		;;
        	*)
        		echo "(REINIT) - Canceled by user"
        		;;
        esac
        exit 0
}



if [ $# -gt 0 ]; then
        case "$1" in
        	--help|-h)
        		show_help
        		;;
        	--reinit)
        		reinit_sniper
        		;;
        	*)
        		echo "Unknown option: $1"
        		echo "Use --help for usage information"
        		exit 1
        		;;
        esac
fi

nmapRESULTS=$CWD/nmap
nessusRESULTS=$CWD/nessus
CONF=$CWD/conf
MSFBIN="/usr/bin/msfconsole -q"

#Tool Prerequisites
EYEWITNESS="/usr/bin/eyewitness"
GOWITNESS="/usr/bin/gowitness"
SQLITE3="/usr/bin/sqlite3"
DIRB="/usr/bin/dirb"

# Map paths to friendly tool names
declare -A tools=(
    ["$EYEWITNESS"]="eyewitness"
    ["$DIRB"]="dirb"
    ["$GOWITNESS"]="gowitness"
    ["$SQLITE3"]="sqlite3"
)

# Loop through and check each tool
for path in "${!tools[@]}"; do
    name="${tools[$path]}"
    if [[ -f "$path" ]]; then
        echo "(OK) - Found tool $path"
    else
        echo "(ERROR) - $name not found - install $name (ex: apt-get install $name)"
        exit 1
    fi
done

DB='msf'

SERVICE='postgresql'
if ps ax | grep -v grep | grep $SERVICE > /dev/null
then
        echo "(OK) - Found $SERVICE service running"
else
        echo "(OK) - Starting $SERVICE .... "
        /etc/init.d/$SERVICE start
        echo "(OK) - Starting $SERVICE service "
fi

#this is needed only if we call msfconsole as opposed to nc to msfd on localhost: 55554
cp $CONF/msf_default.rc $CONF/msf.rc

#Function to run msf_commands
run_msf_commands() {
      /bin/cp $CONF/msf_default.rc $CONF/msf.rc
      for cmd in "$@"; do
          echo "$cmd" >> $CONF/msf.rc
      done
      echo "quit -y" >> $CONF/msf.rc
      $MSFBIN -r $CONF/msf.rc
  }
  
#Only import nmap files if we have new files in nmap/new/*.xml
if ls $nmapRESULTS/new/*.xml &> /dev/null; then
		echo "(OK) - Importing only newer NMAP to $DB database - (all Nmap output in nmap/new directory to $DB...)"
		run_msf_commands "db_import $nmapRESULTS/new/*.xml"
		mv $nmapRESULTS/new/*.xml $nmapRESULTS/import_complete
		echo "(OK) - NMAP - DB Import Complete..."
		/usr/bin/python3 $CWD/tools/sniper.py db_update
else
		echo "(OK) - No new nmap files found in nmap/new directory to import"
fi

#Only import nessus files if we have new files in nessus/new/*.nessus
if ls $nessusRESULTS/new/*.nessus &> /dev/null; then
		echo "(OK) - Importing only newer Nessus to $DB database - (all Nessus output in nessus/new directory to $DB...)"
		run_msf_commands "db_import $nessusRESULTS/new/*.nessus"
		mv $nessusRESULTS/new/*.nessus $nessusRESULTS/import_complete
		echo "(OK) - Nessus - DB Import Complete..."
		/usr/bin/python3 $CWD/tools/sniper.py db_update
else
		echo "(OK) - No new Nessus files found in nessus/new directory to import"
fi

############################################
#Required so that postgres user has access to $CWD change after command
TOTALHOSTS=0
cd /tmp
TOTALHOSTS="$(/usr/bin/sudo -u postgres psql -d $DB -c """Select count(*) from hosts;""" | grep row -B 1| grep -v row)"
cd $CWD


echo "============Phase 1 Nmap Discovery Scan ============"

if [ $TOTALHOSTS -eq "0" ] ; then
	echo "(OK) You have *NO* hosts in the database $DB. Enter the IP Range for QUICK host discovery? [Nmap compatible example - 192.168.1.1-200]"
    	read IPRANGE
	echo "(OK) Starting Nmap Discovery Scan..."
	run_msf_commands "db_nmap -Pn -v --disable-arp-ping -p 22,80,443,445 $IPRANGE --open"

	#We do this to remove filtered ports
        /usr/bin/python3 $CWD/tools/sniper.py db_update
	echo "(OK) Completed Nmap Discovery Scan"

else
	echo "(OK) $TOTALHOSTS Total hosts in database $DB."
	read -p "(?) Do you want nmap to perform a 2nd discovery scan?(y/N)" yn

		case $yn in
                	[Yy]* ) echo "Enter the IP Range for QUICK host discovery? [Nmap compatible example - 192.168.1.1-200]";
                	read IPRANGE;
			echo "(OK) Starting Nmap (2nd) Discovery scan... ";
        		run_msf_commands "db_nmap -Pn -v --disable-arp-ping -p 22,80,443,445 $IPRANGE --open" ;

			#We do this to remove filtered ports
        		/usr/bin/python3 $CWD/tools/sniper.py db_update;
        		echo "(OK) Completed Discovery Scan";;

                	[Nn]* ) echo "(OK) Skipping Nmap (2nd) Discovery scan";;
                	* ) echo "(OK) Skipping Nmap (2nd) Discovery scan";;
        	esac
fi
######################################################################

echo "===========Phase 2 - NMAP Top-### Port Scan==========="

#Careful here --> this SQL took a long time to get accurate!!! 
TODOHOSTS="$(/usr/bin/sudo -u postgres psql -d $DB -c """SELECT DISTINCT H1.address                              
FROM hosts H1
LEFT JOIN 
(SELECT DISTINCT H2.address from hosts H2, services S where S.port > 1 and S.port not in (22,80,443,445) and H2.id in (Select DISTINCT host_id from services where port > 1 and port not in (22,80,443,445)) AND S.host_id = H2.id) AS H2b
ON H1.address = H2b.address
WHERE H2b.address IS NULL AND H1.info IS NULL and H1.os_name like '%Unknown%'"""| grep -v row | grep -v address | grep -v """-""" )"

cd $CWD
if [ -z "$TODOHOSTS" ] ; then
	echo "(OK) Skipping Nmap Top-### Port Scan - No appropriate hosts";
else
#########NMAP Probing Top-### ports for known hosts============"
	#echo "$TODOHOSTS"
	for i in $TODOHOSTS; do TODOHOSTSCOMMA=`echo $TODOHOSTSCOMMA$i\ `; done
	#Removes trailing comma and add space between commas
	TODOHOSTSCOMMA=$(echo "$TODOHOSTSCOMMA" | sed '$s/.$//')
	TODOHOSTSCOMMA=$(echo "$TODOHOSTSCOMMA" | sed 's/,/, /g')
	read -p "(?) Do you want nmap to perform a nmap --top-ports=### scan ?(y/N)" yn	
	case $yn in
		[Yy]* ) read -p "(?) How many tcp ports to scan (1-65535) (default=200) ?(###/200)" numports
			if [ -z "$numports" ] ; then
				numports=200
			else
				echo "Number of Ports chosen="$numports
			fi;;
	esac
        case $yn in
		[Yy]* ) echo "(OK) - Starting Nmap top "$numports" Port Scan ...";
		#Adjustable way to increase timeouts to a function of "$numports".  (X/10)+50
		timeout=$(awk "BEGIN {print int((($numports / 10) + 50) + 0.5)}")
        run_msf_commands \
			"db_nmap --top-ports="$numports" -Pn -v -n --disable-arp-ping --max-rtt-timeout 1500ms --version-intensity 2 --host-timeout "$timeout"s --script-timeout 50s --save -oG ./nmap/top-"$numports"ports-"`date +"%Y-%m-%d"`.gnmap" -oN ./nmap/top-"$numports"ports-"`date +"%Y-%m-%d"`.nmap" $TODOHOSTSCOMMA" \
        	"mv ~/.msf4/local/*.xml ./nmap/top-"$numports"ports-"`date +"%Y-%m-%d"`.xml"";;
		#Considering adding a udp scan, but problem is it's open/filtered and get's deleted later on.  reason is, aux scan needes port 137 .
   		#echo "db_nmap -sU -p 137,161 -Pn -v -n --disable-arp-ping --max-rtt-timeout 1500ms --host-timeout 30s $TODOHOSTSCOMMA" >> $CONF/msf.rc ;

		[Nn]* ) echo "(OK) Skipping Nmap top"$numports" Port Scan";;
		* ) echo "(OK) Skipping Nmap top"$numports" Port Scan";;
        esac
fi
/usr/bin/python3 $CWD/tools/sniper.py db_update

######################################################################

echo "==========Phase 3 General Metasploit (Aux) Scans ================"
#WINWMI auxiliary MSF a)smb_version, b)nbname(for hostname) and c)endpoint_mapper (for other hostname when nbname doesn't work)
TODOHOSTS=""
TODOHOSTS="$(/usr/bin/sudo -u postgres psql -d $DB -c """SELECT DISTINCT host_id from services where 
port in (139,137,445) and info = '' """| grep -v row | grep -v host_id | grep -v """-""" )"
cd $CWD
if [ -z "$TODOHOSTS" ] ; then
	echo "(OK) Skipping Metasploit (Aux) Scan - No appropriate Windows hosts";
else

	read -p "(?) Do you want MSF to determine the Windows OS name/flavor or hostname?(y/N)" yn

        case $yn in
		[Yy]* ) echo "(OK) - Starting MSF auxiliary scan a)SMB Version b)nbname OS Probes... ";
			echo -n "(Optional) Specify the Windows Domain? (. for none)";
			read domain;
			echo -n "(Optional) Specify the Windows username?";
			read user;
			echo -n "(Optional) Specify the Windows password?";
			read -s pass; echo;
            run_msf_commands \
				"use auxiliary/scanner/smb/smb_version" \
				"services -p 445 -R" \
				"set SMBDomain $domain" \
				"set SMBUser $user" \
				"set SMBPass $pass" \
				"run" 
            run_msf_commands \
				"use auxiliary/scanner/netbios/nbname" \
				"services -u -p 139,445 -R" \
				"run"
   			#RPC mapper seemed to muddy waters give too many ports that were more likely internal than external
			#echo "use auxiliary/scanner/dcerpc/endpoint_mapper" >> $CONF/msf.rc;
			#echo "services -p 135 -R" >> $CONF/msf.rc;
            #echo "run" >> $CONF/msf.rc;
			echo "";;

 		[Nn]* ) echo "(OK) Skipping MSF Windows Scan";;
                * ) echo "(OK) Skipping MSF Windows Scan";;
	esac
fi
######################################################################


echo "===========Phase 4 - NMAP Version (-sV) Scan ============"
ALLSVHOSTS="$(/usr/bin/sudo -u postgres psql -d $DB -c """SELECT DISTINCT H.address from hosts H, services S where S.proto = 'tcp' and S.info = '' and H.id in (Select host_id from services where info = '')  AND S.host_id = H.id """ | grep -v row | grep -v address | grep -v """-""" )"
cd $CWD

#echo "Hosts (with empty '' banner ports) that can be nmap -sV scanned.   note hosts with ' ' in banner have been scanned by sniper already: "
for i in $ALLSVHOSTS; do ALLSVHOSTSCOMMA=`echo $ALLSVHOSTSCOMMA$i\,`; done
ALLSVHOSTSCOMMA=$(echo "$ALLSVHOSTSCOMMA" | sed '$s/.$//')

if [ -z "$ALLSVHOSTSCOMMA" ] ; then
	echo "(OK) Skipping Nmap Version Scan - No appropriate hosts";
else
        read -p "(?) Do you want nmap to perform a (-sV) scan to get detailed banner info?(y/N)" yn

        case $yn in
                [Yy]* ) echo "============Nmap Version (-sV) Scan ==========";
                        echo "(OK) - Starting Nmap Version Scan...";
                        #Grouped by PORT: one db_nmap per port, listing every host that still needs that port.
                        #Still only 1 port per host per scan (so a --host-timeout only loses that 1 host:port, not the whole host),
                        #nmap scans all the hosts in parallel, and msfconsole only starts once for the whole phase.
                        SVDIR=$(mktemp -d /tmp/sniper-sv.XXXXXX)
                        /usr/bin/sudo -u postgres psql -d $DB -At -F ' ' -c "SELECT DISTINCT H.address, S.port FROM hosts H, services S WHERE S.proto = 'tcp' AND S.info = '' AND S.host_id = H.id" > $SVDIR/todo.txt
                        SVPORTS=$(cut -d ' ' -f2 $SVDIR/todo.txt | sort -nu)
                        SVTOTAL=$(echo $SVPORTS | wc -w)
                        echo "(OK) - $(wc -l < $SVDIR/todo.txt) host:port pairs to scan across $SVTOTAL distinct ports"
                        /bin/cp $CONF/msf_default.rc $CONF/msf.rc
                        n=0
                        for p in $SVPORTS; do
                                n=$((n+1))
                                awk -v p="$p" '$2 == p {print $1}' $SVDIR/todo.txt > $SVDIR/port_$p.txt
                                echo "db_nmap -sV -Pn -n -T5 --disable-arp-ping --max-rtt-timeout 300ms --version-intensity 6 --host-timeout 20s --script-timeout 10s -iL $SVDIR/port_$p.txt -p $p" >> $CONF/msf.rc
                                #msfconsole passes unknown commands (echo) to the shell - progress line
                                echo "echo OK - Version -sV Scan - port $p done - $n of $SVTOTAL ports" >> $CONF/msf.rc
                        done
                        echo "quit -y" >> $CONF/msf.rc
                        $MSFBIN -r $CONF/msf.rc
                        rm -rf $SVDIR
                        #Every blank tcp port was just tried. Any still blank get ' ' (space) so we don't rescan them later on
                        #(if you Ctrl-C mid-scan this never runs: banners found are kept, blanks just get tried again next time)
                        echo "(OK) - the following number of blank service banners will not be scanned again. "
                        /usr/bin/sudo -u postgres psql -d $DB -c "UPDATE services SET info = ' ' WHERE info = '' AND proto = 'tcp'"

                /usr/bin/python3 $CWD/tools/sniper.py db_update
                echo "(OK) - Nmap Version Scan Complete...";;


                [Nn]* ) echo "(OK) Skipping DB_Nmap -sV scan ";;
                * ) echo "(OK) Skipping Nmap Version Scan ";;
        esac
fi
######################################################################


echo "==========Phase 5 Eyewitness & Gowitness Web Thumbnail Scans ================"
read -p "(?) Do you want to create thumbnails on web ports (80,443,8000,8080,8443 + any MSF 'http' service) with 'eyewitness' , 'gowitness' and 'dirb+gowitness' 404 blank pages ?(y/N)" yn

case $yn in
	[Yy]* ) echo "(OK) Starting - Eyewitness Scan..."
                #ew.db is never deleted by eyewitness, report.html is only written when a run finishes - so ew.db without report.html = interrupted scan
                if test -f "./eyewitness/ew.db" && ! test -f "./eyewitness/report.html"; then
	 		echo "(OK) - Found unfinished scan - resuming.. "
			/usr/bin/sudo -u postgres $EYEWITNESS --resume ./eyewitness/ew.db    			
		else
			/bin/cp $CONF/msf_default.rc /tmp/sniper-eye.msf.rc
			rm -f /tmp/sniper.eyewitness.txt /tmp/sniper.eyewitness.s.txt
			#Common web ports (safety net) + any service MSF identifies as http/https (name or banner)
			echo "services -p 80,443,8000,8080,8443 -u -o /tmp/sniper.eyewitness.txt"  >> /tmp/sniper-eye.msf.rc
			echo "services -S http -u -o /tmp/sniper.eyewitness.s.txt"  >> /tmp/sniper-eye.msf.rc
			echo "quit -y" >> /tmp/sniper-eye.msf.rc
			$MSFBIN -r /tmp/sniper-eye.msf.rc
			rm /tmp/sniper-eye.msf.rc
			#Merge both lists -> host:port, drop RPC-over-HTTP (ncacn_http) false positives, dedupe
			for f in /tmp/sniper.eyewitness.txt /tmp/sniper.eyewitness.s.txt; do
				[ -f "$f" ] && tail -n +2 "$f"
			done | grep -v ncacn_http | cut -d "\"" -f2-4 | grep -v address | sed 's/\",\"/\:/g' | sort -u > /tmp/sniper.eyewitness.b.txt
			rm -f /tmp/sniper.eyewitness.txt /tmp/sniper.eyewitness.s.txt
			IPTARGETS=$(wc -l < /tmp/sniper.eyewitness.b.txt)
			#Hostname targets: some sites only show their real front page when asked by name (Host header / TLS SNI), not by IP.
			#So ALSO screenshot name:port next to IP:port (IP stays too - default site can differ, and eyewitness_rules match on IP).
			#Names come from MSF hosts.name + reverse DNS, and a name is only used if it resolves back to the SAME IP (keeps us in scope).
			rm -f /tmp/sniper.names.txt /tmp/sniper.hostnames.txt
			/usr/bin/sudo -u postgres psql -d $DB -At -F ' ' -c "SELECT address, name FROM hosts WHERE name IS NOT NULL AND name <> ''" > /tmp/sniper.msfnames.txt
			for ip in $(cut -d: -f1 /tmp/sniper.eyewitness.b.txt | sort -u); do
				{ awk -v ip="$ip" '$1 == ip {print $2}' /tmp/sniper.msfnames.txt
				  getent hosts "$ip" | awk '{for (i=2; i<=NF; i++) print $i}'
				} | tr 'A-Z' 'a-z' | sort -u | while read -r name; do
					[ -z "$name" ] || [ "$name" = "$ip" ] && continue
					if getent ahostsv4 "$name" | awk '{print $1}' | grep -qxF "$ip"; then
						echo "(OK) - Hostname $name -> $ip (forward-confirmed)"
						echo "$ip $name" >> /tmp/sniper.names.txt
					fi
				done
			done
			if [ -s /tmp/sniper.names.txt ]; then
				#for every IP:port, add name:port for each confirmed name of that IP
				awk 'NR==FNR {names[$1]=names[$1] " " $2; next}
				     {split($0, a, ":"); if (a[1] in names) {n=split(names[a[1]], list, " "); for (i=1; i<=n; i++) print list[i] ":" a[2]}}' \
				     /tmp/sniper.names.txt /tmp/sniper.eyewitness.b.txt | sort -u > /tmp/sniper.hostnames.txt
				cat /tmp/sniper.hostnames.txt >> /tmp/sniper.eyewitness.b.txt
			fi
			echo "(OK) - Found $IPTARGETS IP web targets + $(cat /tmp/sniper.hostnames.txt 2>/dev/null | wc -l) hostname web targets for eyewitness/gowitness"
			rm -f /tmp/sniper.msfnames.txt /tmp/sniper.names.txt /tmp/sniper.hostnames.txt
			chmod o+w .
	  		/usr/bin/sudo -u postgres $EYEWITNESS -f /tmp/sniper.eyewitness.b.txt --no-prompt --max-retries 0 --web --timeout 5 --threads 20 -d eyewitness
			#Fresh run: eyewitness wipes ./eyewitness itself, so start gowitness fresh too (no duplicate rows, dirb won't redo old 404s)
			rm -f gowitness.sqlite3
			rm -rf screenshots
	  		/usr/bin/sudo -u postgres $GOWITNESS scan file -f /tmp/sniper.eyewitness.b.txt --write-db --log-scan-errors
			#Remove 400 response code (http/https protocol mismatch)
			/usr/bin/sudo -u postgres $SQLITE3 gowitness.sqlite3 "DELETE FROM results WHERE response_code = 400;"
			
	  		# DIRB integration
	  		rm -f /tmp/dirb.go.txt /tmp/dirb.url.txt /tmp/dirb.txt /tmp/dirb.to_delete.txt
	  		# Extract 404 URLs
	  		/usr/bin/sudo -u postgres $SQLITE3 gowitness.sqlite3 "SELECT url FROM results WHERE response_code=404;" > /tmp/dirb.url.txt
	  		# Open file descriptor 3 for reading the URL list
	  		exec 3</tmp/dirb.url.txt
	  		# Read from file descriptor 3
	  		while IFS= read -r base_url <&3; do
	  			echo "[*] Scanning $base_url with dirb..."
				rm -f /tmp/dirb.txt
	  			$DIRB "$base_url" /usr/share/dirb/wordlists/small.txt -o /tmp/dirb.txt  -r
		  		# Extract found paths
		  		grep '^+' /tmp/dirb.txt | cut -d " " -f2 > /tmp/dirb.go.txt
				# Screenshot discovered paths (only if dirb found any)
				if [ -s /tmp/dirb.go.txt ]; then
					/usr/bin/sudo -u postgres $GOWITNESS scan file -f /tmp/dirb.go.txt --write-db --log-scan-errors
				fi
				#If we have a 404 directory, we don't care about it.
				/usr/bin/sudo -u postgres $SQLITE3 gowitness.sqlite3 "DELETE FROM results WHERE response_code=404 and url like '${base_url}/%';"
	  		done
	  		# Close file descriptor
	  		exec 3<&-
	  		#Cleanup any IP:port(404's) base url's that we now have new information on from dirb  
	  		/usr/bin/sudo -u postgres $SQLITE3 gowitness.sqlite3 "
	  		DELETE FROM results
	  		WHERE response_code = 404
  	  		AND EXISTS (
    	  		SELECT 1 FROM results AS r2
    	  		WHERE r2.url LIKE results.url || '/%' AND r2.response_code != 404
  	  		);
	  		"
	  		# Clean up
	  		rm -f /tmp/dirb.go.txt /tmp/dirb.url.txt /tmp/dirb.txt /tmp/dirb.to_delete.txt /tmp/sniper.eyewitness.b.txt
       		fi
		echo "(OK) Eyewitness & Gowitness scan complete - see ./eyewitness/report.html & ./gowitness.sqlite3";;
    [Nn]* ) echo "(OK) Skipping Eyewitness & Gowitness Scan";;
    * ) echo "(OK) Skipping Eyewitness & Gowitness Scan";;
esac
##################################################
	

echo "=============Report====================="
read -p "(?) Do you want SNIPER to run the sniper report?(Y/n)" yn

case $yn in
	[Yy]* ) /usr/bin/python3 $CWD/tools/sniper.py;;
	[Nn]* ) echo "(OK) Skipping sniper report";;
	* ) /usr/bin/python3 $CWD/tools/sniper.py;;
esac
 
echo "(OK) SNIPER COMPLETE"


