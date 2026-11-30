from datetime import datetime


class st_obj_process_n_thread:
    def __init__(self, **kwargs):
        if len(kwargs) != 0:
            if kwargs['syntraf_instance_type'] == "LISTENER" or kwargs['syntraf_instance_type'] == "CONNECTOR":
                self.syntraf_instance_type = kwargs['syntraf_instance_type']
                self.name = kwargs['name']
                self.subproc = kwargs['subproc']
                self.starttime = kwargs['starttime']
                self.last_activity = datetime.now()
                self.group = kwargs['group']
                self.opposite_side = kwargs['opposite_side']
                self.port = kwargs['port']
                self.bidir_src_port = None
                self.bidir_local_addr = None
                self.bidir_src_port_cpt = 0
                self.line_read = None
                self.packet_sent = None
                # Session iperf3 : le pair a-t-il répondu, et quand est arrivée la dernière mesure (monotone) ?
                self.peer_reached = False
                # Retiré par close() : un iperf3 que la surveillance lance après coup est alors tué (voir adopt)
                self.closing = False
                self.measured_at = None
            elif kwargs['syntraf_instance_type'] == "SERVER" or kwargs['syntraf_instance_type'] == "CLIENT" or \
                    kwargs['syntraf_instance_type'] == "SERVER_SOCKET" or kwargs['syntraf_instance_type'] == "READ_LOG" or kwargs['syntraf_instance_type'] == "WEBUI" or kwargs['syntraf_instance_type'] == "COVARIANCE" or kwargs['syntraf_instance_type'] == "STATS" or kwargs['syntraf_instance_type'] == "UDP_HOLE":
                self.syntraf_instance_type = kwargs['syntraf_instance_type']
                self.exit_boolean = kwargs['exit_boolean']
                self.name = kwargs['name']
                self.thread_obj = kwargs['thread_obj']
                self.starttime = kwargs['starttime']
                self.last_activity = datetime.now()
                self.group = kwargs['group']
                self.opposite_side = kwargs['opposite_side']
                self.port = kwargs['port']
                self.bidir_src_port = None
                self.bidir_src_port_cpt = 0
                self.bidir_local_addr = None
                self.line_read = None
                self.packet_sent = None

            if kwargs['syntraf_instance_type'] == "READ_LOG":
                self.iperf3_obj_process_n_thread = None

            if kwargs['syntraf_instance_type'] == "CONNECTOR":
                self.bidir_src_port = kwargs['bidir_src_port']
                self.bidir_local_addr = kwargs['bidir_local_addr']

    def __str__(self):
        if self.syntraf_instance_type == "CONNECTOR":
            return f"name: {self.name}, syntraf_instance_type: {self.syntraf_instance_type}, running: {self.getstatus()}, bidir_src_port: {self.bidir_src_port}"
        else:
            return f"name: {self.name}, syntraf_instance_type: {self.syntraf_instance_type}, running: {self.getstatus()}"

    def asjson(self):
        return {'starttime': self.starttime, 'syntraf_instance_type': self.syntraf_instance_type, 'group': self.group, 'opposite_side': self.opposite_side, 'listener_port': self.port}

    def getstatus(self):
        if hasattr(self, 'subproc'):
            if self.subproc:
                if self.subproc.poll() is None:
                    return True
                else:
                    return False
            else:
                return False
        elif hasattr(self, 'thread_obj'):
            return self.thread_obj.is_alive()

    def getpid(self):
        if hasattr(self, 'subproc'):
            if self.subproc:
                if self.subproc.poll() is None:
                    return self.subproc.pid
                else:
                    return 0
            else:
                return 0
        elif hasattr(self, 'thread_obj'):
            return self.thread_obj.native_id

    def close(self):
        if hasattr(self, 'subproc'):
            self.closing = True  # avant de lire subproc : voir adopt()
            if self.subproc:
                self.subproc.kill()
        elif hasattr(self, 'thread_obj'):
            self.thread_obj.join(0.01)

    def adopt(self, proc):
        """Range le processus lancé par la surveillance. Si NEWCONFIG a retiré cet objet entre-temps (close() ne
        voyait pas encore de processus à tuer), le processus est tué ici : sinon il resterait iperf3 orphelin, et le
        tour suivant en lancerait un second pour le même flux. Chaque côté écrit puis lit (subproc / closing) : l'un des
        deux voit toujours l'autre. Renvoie False si le processus a été tué."""
        self.subproc = proc
        if getattr(self, 'closing', False):
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:  # noqa: BLE001 - déjà terminé
                pass
            return False
        return True

    def touch_last_activity(self):
        self.last_activity = datetime.now()

