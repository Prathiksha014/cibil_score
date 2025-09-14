import psutil
import time
import logging
from django.utils.deprecation import MiddlewareMixin
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.models import Session
from django.utils.timezone import now

logger = logging.getLogger('api_logger')



class TrafficMonitoringMiddleware(MiddlewareMixin):

    def process_request(self, request):
        request.start_time = time.time()

    def process_response(self, request, response):
        # --- Timing ---
        request_start_time = getattr(request, "start_time", time.time())
        request_end_time = time.time()
        duration_total = request_end_time - request_start_time

        # --- Memory ---
        memory_used_mb = psutil.virtual_memory().used / (1024 * 1024)

        # --- User ---
        user = getattr(request, 'user', AnonymousUser())
        user_status = "authenticated" if user.is_authenticated else "anonymous"
        user_id = user.id if user.is_authenticated else None

        # --- Session ---
        session_id = getattr(request.session, 'session_key', None)
        concurrent_sessions = self.get_concurrent_sessions(user) if user.is_authenticated else None

        # --- Network ---
        remote_ip = self.get_client_ip(request)
        user_agent = request.META.get('HTTP_USER_AGENT', 'unknown')

        # --- Request/Response ---
        request_time_in = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(request_start_time))
        response_time_out = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(request_end_time))
        bytes_received = int(request.META.get('CONTENT_LENGTH', 0) or 0)
        bytes_sent = len(response.content)
        page_request = request.path
        page_response = str(response.content[:200])
        status_code = response.status_code

        # --- MAC Address ---
        mac_address = self.get_mac_address()

        # --- Format log ---
        log_output = f"""
---- Traffic Log ----
Timestamp           : {request_time_in}
User ID             : {user_id}
Remote IP           : {remote_ip}
Method              : {request.method}
Request Time In     : {request_time_in}
Response Time Out   : {response_time_out}
Request Bandwidth   : {bytes_received} bytes
Response Bandwidth  : {bytes_sent} bytes
Session ID          : {session_id}
Concurrent Sessions : {concurrent_sessions}
MAC Address         : {mac_address}
User Agent          : {user_agent}
Status              : {status_code}
Page Request        : {page_request}
Page Response       : {page_response}
User Page Req Time  : {request_start_time:.6f}
User Page Resp Time : {request_end_time:.6f}
Response Time Total : {duration_total:.6f} seconds
Memory Used         : {memory_used_mb:.2f} MB
---------------------
"""
        logger.info(log_output)

        # Optional: print to console too
        print(log_output)

        return response

    def get_client_ip(self, request):
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip

    def get_mac_address(self):
        import uuid
        mac = uuid.getnode()
        mac_address = ':'.join(("%012X" % mac)[i:i+2] for i in range(0, 12, 2))
        return mac_address

    def get_concurrent_sessions(self, user):
        sessions = Session.objects.filter(expire_date__gte=now())
        count = 0
        for session in sessions:
            data = session.get_decoded()
            if data.get('_auth_user_id') == str(user.id):
                count += 1
        return count
