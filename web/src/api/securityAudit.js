import service from '@/utils/request';
import { USER_API } from '@/utils/requestConstants';

export const openSecurityAudit = () => {
  return service({
    url: `${USER_API}/finsafe/audit/session`,
    method: 'post',
  });
};
