<template>
  <div class="wp">
    <iframe v-if="ready" :src="frameUrl" title="安全与审计"></iframe>
    <div v-else-if="checked" class="empty">
      <div class="title">{{ $t('securityAudit.unavailable') }}</div>
      <div class="hint">{{ $t('securityAudit.hint') }}</div>
    </div>
  </div>
</template>

<script>
import { openSecurityAudit } from '@/api/securityAudit';

export default {
  name: 'SecurityAudit',
  data() {
    return {
      checked: false,
      ready: false,
      frameUrl: `${window.location.origin}/finsafe/audit/`,
    };
  },
  mounted() {
    this.open();
  },
  methods: {
    async open() {
      try {
        const res = await openSecurityAudit();
        this.ready = !!(res.data && res.data.enabled);
      } catch (err) {
        this.ready = false;
      } finally {
        this.checked = true;
      }
    },
  },
};
</script>

<style lang="scss" scoped>
.wp {
  width: calc(100% + 32px);
  height: calc(100vh - 32px);
  min-height: 640px;
  margin: -16px;
  background: #f3f3f3;
  iframe {
    display: block;
    width: 100%;
    height: 100%;
    border: none;
    background: #f3f3f3;
  }
}
.empty {
  padding: 48px 24px;
  color: #4e5969;
  .title {
    font-size: 16px;
    font-weight: 500;
    margin-bottom: 8px;
  }
  .hint {
    max-width: 560px;
    line-height: 1.6;
  }
}
</style>
