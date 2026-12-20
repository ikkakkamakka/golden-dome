# Golden Dome: a diary of the home's internet connections, from the copied router traffic. Log only.
@load policy/tuning/json-logs
@load misc/capture-loss
@load misc/stats

redef Site::local_nets += { 192.168.0.0/16, 100.64.0.0/10 };      # everything leaves as HomeRouter's outside address
redef Log::default_rotation_interval = 1 hr;
redef Log::default_rotation_dir = "/var/log/gd-zeek/archive";
redef LogAscii::enable_leftover_log_rotation = T;                  # after a crash, keep the unfinished log instead of overwriting it
redef HTTP::default_capture_password = F;
redef FTP::default_capture_password = F;

# Web addresses can carry sign-in tokens and search terms after the "?", so that part is never written down.
function bare(s: string): string { return sub(s, /[?#].*$/, ""); }
hook HTTP::log_policy(rec: HTTP::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( rec?$uri ) rec$uri = bare(rec$uri);
	if ( rec?$referrer ) rec$referrer = bare(rec$referrer);
	if ( rec?$username ) delete rec$username;
	}

# Not needed here
event zeek_init() &priority=-10
	{
	Log::disable_stream(SMTP::LOG);
	Log::disable_stream(PacketFilter::LOG);
	}
